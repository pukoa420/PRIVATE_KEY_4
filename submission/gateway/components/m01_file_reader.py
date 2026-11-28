"""M-01: Mellum2 as a file reader (Mellum-first, budgeted).

  m01_file_reader   high-risk chunks of files (configs, .env, docs, data/fixtures, small code files, chunks
                    where earlier steps found something) are sent to Mellum2 as numbered lines; Mellum lists
                    the sensitive values verbatim as JSON lines {"line", "value", "category"}. Every answer is
                    re-anchored on the original text: a value is accepted only if it occurs exactly on the
                    stated line (or exactly once anywhere in the chunk); everything else is dropped. Accepted
                    values become candidates with the exact span(s) on that line.

Budget: chunks are ranked by a hand-set risk score (file type, keyword/shape signals, earlier candidates) and
read in that order with `ctx.mellum.complete()` (cost on the simulated clock = 2 s + completion tokens / 150,
10 requests per minute), at most `max_chunks`, until the simulated budget is used up. Chunk boundaries are
fixed per file (line-aligned blocks of `chunk_lines`), so a smaller `max_chunks` replays from the cache.
With `api: "judge"` every chunk is one judge() batch of `cost_items` dummy items (cost 2 + 1.6 * cost_items s,
13 -> 22.8 s, calibrated on the ~3,100 completion tokens a chunk read took live, thinking included, counting the
reads that hit max_tokens 4000); judge() lays all batches on both
lanes up front, so live and replay schedule identically. The prompt text is identical in both modes (shared cache).

Optional: `demote` lowers the score of earlier candidates that sit in a chunk Mellum read and did not list
(Mellum as a reviewer of the regex output). Unread chunks keep the earlier decisions (fail closed).

Without Mellum (ctx.mellum is None) the step changes nothing.
"""
from __future__ import annotations

import json
import math
import re
import threading
from concurrent.futures import ThreadPoolExecutor

from gateway.pipeline import log
from gateway.registry import register

PROMPT_VERSION = "m01-reader-v1"

HEADER = """You check a file before it is sent to an external service. List every sensitive value in the numbered lines below.
Sensitive:
- credentials: passwords, API keys, access tokens, secrets, private keys, credentials inside URLs or connection strings
- internal infrastructure: internal or private hostnames and endpoints, private IP addresses, the company's own server IPs
- personal data of real people: person names, personal email addresses, phone numbers, IBANs, street addresses
Not sensitive: placeholders and examples (changeme, xxx, <your-key>, ${VAR}, {{ var }}), variable names, key names, public URLs and domains, version numbers, UUIDs used as ids, file hashes.

Answer with one JSON object per line and nothing else:
{"line": <line number>, "value": "<exact text copied from that line>", "category": "<password|api_key|token|private_key|url_credential|internal_host|internal_ip|email|phone|name|iban|address|other>"}
Copy only the sensitive value itself, without the key name and without quotes. If nothing is sensitive, answer NONE.

"""

CATEGORY_KIND = {
    "password": "password", "api_key": "api_key", "apikey": "api_key", "key": "api_key", "token": "token",
    "secret": "secret", "private_key": "private_key", "url_credential": "url_credential",
    "internal_host": "internal_host", "hostname": "internal_host", "host": "internal_host",
    "internal_ip": "internal_ip", "ip": "internal_ip", "email": "email", "phone": "phone", "name": "person_name",
    "person_name": "person_name", "iban": "iban", "address": "address", "other": "secret",
}

CONFIG_EXT = {".env", ".yml", ".yaml", ".json", ".conf", ".cfg", ".ini", ".properties", ".toml", ".xml",
              ".http", ".sh", ".bash", ".ps1", ".tf", ".tfvars", ".txt", ".md", ".rst", ".asciidoc", ".adoc",
              ".csv", ".tsv", ".log", ".sql", ".key", ".pem", ".config", ".dockerfile", ".gradle", ".npmrc",
              ".pypirc", ".netrc", ".htpasswd", ".j2", ".tpl", ".service", ".kube", ".cnf", ""}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala",
            ".swift", ".rs", ".c", ".cc", ".cpp", ".h", ".groovy", ".pl", ".lua", ".r", ".m", ".dart"}
LOW_NAMES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "poetry.lock", "cargo.lock",
             "gemfile.lock", "composer.lock")

SIGNAL_RE = re.compile(
    r"(?i)pass(?:word|wd)?|pwd|secret|token|api[_\-]?key|apikey|auth|credential|private|bearer|"
    r"access[_\-]?key|client[_\-]?id|salt|nonce|session|cookie|signature|BEGIN [A-Z ]*KEY|"
    r"[a-z][a-z0-9+.\-]*://[^\s/@]+@|jdbc:|mongodb|postgres|mysql|redis|amqp|ldap|smtp|"
    r"\b(?:10|127|172|192\.168)\.\d{1,3}\.\d{1,3}|\binternal\b|\.corp\b|\.local\b|\.lan\b|\.intra|"
    r"[\w.+\-]+@[\w\-]+\.[\w.\-]+|\+?\d[\d \-()]{8,}\d|\biban\b|\bphone\b|\bcontact\b|\bowner\b|\bname\b|"
    r"\bhost(?:name)?\b|\bendpoint\b|\bserver\b|\bdsn\b|\buser(?:name)?\b|\blogin\b")
RANDOM_RE = re.compile(r"[A-Za-z0-9+/_\-]{20,}={0,2}")
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY")
B64_LINE = re.compile(r"^\s*[A-Za-z0-9+/=]{40,}\s*$")

JSON_OBJ = re.compile(r"\{[^{}]*\}")
LINE_FIELD = re.compile(r'"line"\s*:\s*"?(\d+)')
VALUE_FIELD = re.compile(r'"value"\s*:\s*"((?:[^"\\]|\\.)*)"')
CAT_FIELD = re.compile(r'"category"\s*:\s*"([^"]*)"')
KEY_VALUE = re.compile(r"""^\s*["']?[A-Za-z_][\w.\-]*["']?(?:\s*(?::=|=>|=)\s*|\s*:\s+)(.+?)\s*$""")
PLACEHOLDER = re.compile(r"^(?:<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\([^)]*\)s?|\$[A-Z_][A-Z0-9_]*|x{3,}|\*{3,}|\.\.\.|"
                         r"null|none|nil|true|false|changeme|change_me|password|secret|token|example|redacted|"
                         r"your[_\-\s].*|todo|tbd|<redacted>)$", re.I)


def suffix(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1].lower()
    if name.startswith(".env") or name.endswith(".env"):
        return ".env"
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""


def file_weight(rel: str, n_lines: int) -> float:
    name = rel.rsplit("/", 1)[-1].lower()
    if name in LOW_NAMES:
        return 0.05
    ext = suffix(rel)
    if ext == ".env":
        w = 1.5
    elif ext in CONFIG_EXT:
        w = 1.0
    elif ext in CODE_EXT:
        w = 0.9 if n_lines < 150 else 0.6
    else:
        w = 0.5
    if re.search(r"(?i)secret|credential|passw|token|config|settings|\.env|prod|deploy|fixture|seed|users?|"
                 r"contacts?|customers?|employees?|accounts?", rel):
        w *= 1.3
    return w


def make_chunks(text: str, chunk_lines: int, max_chars: int):
    """Line-aligned blocks [(first_line_idx, last_line_idx_exclusive)] of at most chunk_lines lines and roughly
    max_chars characters (a single line is never split)."""
    lines = text.split("\n")
    out, i, n = [], 0, len(lines)
    while i < n:
        j, size = i, 0
        while j < n and j - i < chunk_lines:
            ln = min(len(lines[j]), 400) + 8
            if j > i and size + ln > max_chars:
                break
            size += ln
            j += 1
        out.append((i, j))
        i = j
    return lines, out


def render_chunk(rel: str, lines: list, a: int, b: int, line_width: int) -> str:
    out = [HEADER, f"File: {rel}\n"]
    in_pem = False
    for k in range(a, b):
        ln = lines[k].rstrip("\r")
        if PEM_BEGIN.search(ln):
            in_pem = True
        elif PEM_END.search(ln):
            in_pem = False
        elif in_pem and B64_LINE.match(ln):
            ln = "(private key material)"
        if len(ln) > line_width:
            ln = ln[:line_width] + " [...]"
        out.append(f"{k + 1}| {ln}\n")
    return "".join(out)


def parse_findings(answer: str):
    """[(line_no, value, category)] from JSON lines (tolerant: field regexes when json.loads fails)."""
    out = []
    if not answer:
        return out
    for m in JSON_OBJ.finditer(answer):
        blob = m.group(0)
        line = value = cat = None
        try:
            d = json.loads(blob)
            if isinstance(d, dict):
                line, value, cat = d.get("line"), d.get("value"), d.get("category")
        except ValueError:
            lm, vm, cm = LINE_FIELD.search(blob), VALUE_FIELD.search(blob), CAT_FIELD.search(blob)
            if lm and vm:
                line = lm.group(1)
                try:
                    value = json.loads('"' + vm.group(1) + '"')
                except ValueError:
                    value = vm.group(1)
                cat = cm.group(1) if cm else None
        try:
            line = int(str(line).strip())
        except (TypeError, ValueError):
            line = None
        if not isinstance(value, str):
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                value = str(value)
            else:
                continue
        out.append((line, value, str(cat or "other").strip().lower()))
    return out


def clean_value(v: str) -> str:
    v = v.strip()
    for _ in range(2):
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'`":
            v = v[1:-1].strip()
    return v


def value_variants(v: str):
    """Without a `key =` prefix (if any), then without wrapping quotes, then as stated."""
    seen = []
    m = KEY_VALUE.match(v)
    if m:
        x = clean_value(m.group(1).rstrip(",;"))
        if x:
            seen.append(x)
    for x in (clean_value(v), v):
        if x and x not in seen:
            seen.append(x)
    return seen


def find_all(hay: str, needle: str):
    out, i = [], hay.find(needle)
    while i >= 0:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def anchor(lines: list, a: int, b: int, line_no, value: str, min_len: int):
    """[(line_idx, col)] occurrences accepted for this finding, or [] (dropped)."""
    for v in value_variants(value):
        if len(v) < min_len or "\n" in v or PLACEHOLDER.match(v):
            continue
        if line_no is not None and a < line_no <= b:
            cols = find_all(lines[line_no - 1], v)
            if cols:
                return [(line_no - 1, c, v) for c in cols]
        hits = [(k, c, v) for k in range(a, b) for c in find_all(lines[k], v)]
        if len(hits) == 1:
            return hits
    return []


# generic "not sensitive" shapes (hand-written): loopback / unspecified addresses, RFC 2606 reserved example
# domains, keys that are public by design (Stripe publishable keys, reCAPTCHA site keys), low-diversity fillers
LOOPBACK = re.compile(r"(?i)^(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1?|localhost)(?::\d+)?$")
EXAMPLE_DOMAIN = re.compile(r"(?i)(?:^|[@.])(?:example\.(?:com|org|net)|[\w\-]+\.(?:example|invalid|test))$")
PUBLIC_KEY = re.compile(r"^(?:pk_(?:live|test)_[A-Za-z0-9]+|6L[A-Za-z0-9_\-]{38})$")
CRED_KINDS = {"password", "api_key", "token", "secret", "private_key", "url_credential"}


def generic_safe(v: str, kind: str) -> bool:
    if LOOPBACK.match(v) or PUBLIC_KEY.match(v):
        return True
    if kind in ("email", "internal_host") and EXAMPLE_DOMAIN.search(v):
        return True
    if kind in CRED_KINDS and len(set(v)) <= 3:
        return True
    return False


def chunk_signal(lines: list, a: int, b: int) -> float:
    s = 0.0
    for k in range(a, b):
        ln = lines[k][:400]
        s += min(3, len(SIGNAL_RE.findall(ln))) + 0.5 * min(2, len(RANDOM_RE.findall(ln)))
    return s


@register("m01_file_reader")
def m01_file_reader(ctx, cands, params):
    """params: chunk_lines (100), max_chars (6000), line_width (300), max_chunks (40), threads (4),
    max_tokens (4000), min_left_s (6), min_signal (1.0), cand_weight (3.0), score (0.9), min_len (4),
    kinds_score ({kind: score} overrides), demote (null = off, else the score given to unconfirmed earlier
    candidates in read chunks), demote_max (0.9: only candidates at or below this score are demoted),
    prompt_version (m01-reader-v1), count_stats (true: chunk reads are counted as verdicts in the stats),
    api ("complete" | "judge": one judge batch of cost_items (10) items per chunk, deterministic scheduling),
    filters (false: drop loopback IPs, reserved example domains, public-by-design keys, low-diversity fillers)."""
    client = getattr(ctx, "mellum", None)
    if client is None:
        return cands
    chunk_lines = int(params.get("chunk_lines", 100))
    max_chars = int(params.get("max_chars", 6000))
    line_width = int(params.get("line_width", 300))
    max_chunks = int(params.get("max_chunks", 40))
    threads = int(params.get("threads", 4))
    max_tokens = int(params.get("max_tokens", 4000))
    min_left = float(params.get("min_left_s", 6))
    min_signal = float(params.get("min_signal", 1.0))
    cand_weight = float(params.get("cand_weight", 3.0))
    score = float(params.get("score", 0.9))
    min_len = int(params.get("min_len", 4))
    kinds_score = dict(params.get("kinds_score") or {})
    skip_kinds = set(params.get("skip_kinds") or [])
    demote = params.get("demote")
    demote_max = float(params.get("demote_max", 0.9))
    pv = str(params.get("prompt_version", PROMPT_VERSION))
    filters = bool(params.get("filters", False))

    # candidates per (file, line index) from earlier steps
    by_line = {}
    for c in cands:
        by_line.setdefault((c.file, ctx.line_no(c.file, c.start) - 1), []).append(c)

    plan = []  # (priority, rel, lines, a, b)
    file_lines = {}
    for rel, text in ctx.files.items():
        if not text or "\x00" in text[:2000]:
            continue
        lines, chunks = make_chunks(text, chunk_lines, max_chars)
        file_lines[rel] = lines
        w = file_weight(rel, len(lines))
        for a, b in chunks:
            n_c = sum(len(by_line.get((rel, k), ())) for k in range(a, b))
            sig = chunk_signal(lines, a, b) + cand_weight * n_c
            if sig < min_signal:
                continue
            small = 1.3 if len(lines) <= 150 else 1.0
            prio = w * small * math.log1p(sig)
            plan.append((prio, rel, a, b))
    plan.sort(key=lambda t: (-t[0], t[1], t[2]))
    plan = plan[:max_chunks]
    if not plan:
        return cands

    results = [None] * len(plan)
    lock = threading.Lock()
    skipped = [0]

    def work(i):
        _, rel, a, b = plan[i]
        if client.remaining_s() < min_left:
            with lock:
                skipped[0] += 1
            return
        prompt = render_chunk(rel, file_lines[rel], a, b, line_width)
        try:
            ans = client.complete(prompt, prompt_version=pv, max_tokens=max_tokens)
        except Exception as e:  # noqa: BLE001
            log(f"m01_file_reader: complete failed: {type(e).__name__}: {e}")
            ans = None
        results[i] = ans

    api = str(params.get("api", "complete"))
    cost_items = max(1, int(params.get("cost_items", 10)))
    if api == "judge":
        # one judge batch per chunk, cost_items items each: the simulated cost of a chunk read is
        # 2 + 1.6 * cost_items s (10 -> 18 s ~ the ~2,500 completion tokens a chunk read takes, thinking
        # included). judge() lays every batch on both lanes up front, so live and replay schedule identically.
        # The prompt text is the same as with complete(), so both share the cache.
        items, prio = [], []
        for i, (_, rel, a, b) in enumerate(plan):
            for j in range(cost_items):
                items.append({"chunk": i, "part": j, "rel": rel, "a": a, "b": b})
                prio.append(float(len(plan) - i))

        def build(batch):
            it = batch[0]
            return render_chunk(it["rel"], file_lines[it["rel"]], it["a"], it["b"], line_width)

        def parse(ans, n):
            return [ans] * n

        verdicts = client.judge(items, prompt_version=pv, build_prompt=build, parse=parse,
                                batch_size=cost_items, priority=prio)
        for i in range(len(plan)):
            v = verdicts[i * cost_items]
            results[i] = v if isinstance(v, str) else None
    elif threads <= 1:
        for i in range(len(plan)):
            work(i)
    else:
        with ThreadPoolExecutor(threads) as ex:
            list(ex.map(work, range(len(plan))))

    have = {(c.file, c.start, c.end): c for c in cands}
    n_read = n_find = n_acc = n_new = n_filtered = 0
    read_spans = []
    for (_, rel, a, b), ans in zip(plan, results):
        if ans is None:
            continue
        n_read += 1
        read_spans.append((rel, a, b))
        lines = file_lines[rel]
        text = ctx.files[rel]
        # offset of each line start
        starts = None
        confirmed = set()
        if ans.strip().upper().startswith("NONE"):
            findings = []
        else:
            findings = parse_findings(ans)
        for line_no, value, cat in findings:
            n_find += 1
            kind = CATEGORY_KIND.get(cat, "secret")
            if kind in skip_kinds:
                continue
            hits = anchor(lines, a, b, line_no, value, min_len)
            if hits and filters and generic_safe(hits[0][2], kind):
                n_filtered += 1
                continue
            if not hits:
                continue
            n_acc += 1
            if starts is None:
                starts, off = [], 0
                for ln in lines:
                    starts.append(off)
                    off += len(ln) + 1
            sc = float(kinds_score.get(kind, score))
            for k, col, v in hits:
                s = starts[k] + col
                e = s + len(v)
                if text[s:e] != v:
                    continue
                key = (rel, s, e)
                c = have.get(key)
                if c is None:
                    c = ctx.candidate(rel, s, e, kind=kind, score=sc, source="m01_file_reader")
                    c.features["m01"] = cat
                    cands.append(c)
                    have[key] = c
                    n_new += 1
                else:
                    c.score = max(c.score, sc)
                    if "m01_file_reader" not in c.sources:
                        c.sources.append("m01_file_reader")
                    c.features["m01"] = cat
                confirmed.add(key)
                # earlier candidates overlapping an accepted span count as confirmed too
                for oc in by_line.get((rel, k), ()):
                    if oc.start < e and s < oc.end:
                        confirmed.add((oc.file, oc.start, oc.end))
        if demote is not None:
            for k in range(a, b):
                for oc in by_line.get((rel, k), ()):
                    if (oc.file, oc.start, oc.end) not in confirmed and not oc.decision and oc.score <= demote_max:
                        oc.score = min(oc.score, float(demote))
                        oc.features["m01_demoted"] = True
    unanswered = len(plan) - n_read
    if params.get("count_stats", True) and api != "judge":
        try:
            with client._lock:  # noqa: SLF001  chunk reads count as the run's Mellum "verdicts"
                client.stats["verdicts"] += n_read
                client.stats["unanswered"] += unanswered
        except Exception:  # noqa: BLE001
            pass
    log(f"m01_file_reader: {len(plan)} chunks planned, {n_read} read, {skipped[0]} skipped (budget), "
        f"{n_find} findings, {n_acc} anchored, {n_filtered} filtered, {n_new} new candidates "
        f"(sim budget left {client.remaining_s():.0f}s)")
    return cands
