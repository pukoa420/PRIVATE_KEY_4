"""R3: key-name induction: learn a repository's own secret-carrying key names from the engine's sure hits.

A credential stored under an unusual key name (`sesam_wort = ...`, `door: ...`) is only found when its value
looks like a secret. But inside one repository the same odd key name tends to carry secrets again and again.
So after the engine has decided, this step looks at every `key = value` / `key: value` assignment in the repo:

  1. count, per key name, how many of its literal values the engine masks (m) and how many it sees (n);
  2. a key with m >= min_masked and m / n >= min_share is a secret-carrying key OF THIS REPO;
  3. every other literal value of such a key is masked too: an existing candidate that was only kept back by
     the agreement rule or a threshold is switched to "mask", and a value no generator proposed gets a new
     candidate. Only credentials count: values that are hosts, addresses or personal data are left to their
     own rules. Values an explicit public-value filter kept (placeholders, templates, example keys, hashes in
     hash contexts, ...) stay unmasked, and so do references, calls, booleans, numbers and very short values.

Nothing is learned across repositories and no key name is built in: the evidence is the repo itself.

params:
  min_masked   2      masked values a key needs
  min_share    0.6    share of the key's literal values that the engine masks
  min_len      4      shortest value that is added
  max_len      400
  score        0.9    score of added / switched candidates
  stop_keys    [...]  key names that are never learned (generic data keys, see STOP_KEYS)
  skip_known   true   key names that already say "credential" (password, token, secret, api_key, ...) are not
                      learned: the keyword rules own them and have already weighed their weak values
                      (`password: test`); this step is for the names those rules do not know

Standard library only; hand-written regexes, no dev values.
"""
from __future__ import annotations

import re

from gateway.pipeline import Candidate, is_selected
from gateway.registry import register

# generic data keys: a few masked values under them say nothing about the others
STOP_KEYS = frozenset("""
name value values key keys id ids type types data text title label description desc message msg comment
content body url uri href src link path file filename dir host hostname server port user username email
version tag date time result results default example test expected actual output input args arg param params
string str val item items field fields code status state mode level format lang locale description summary
""".split())

# infrastructure and personal data are judged by their own detectors: a public host or an example IBAN under
# the same key as an internal one is not a secret, so such keys are never learned
OTHER_KINDS = frozenset({"internal_host", "internal_ip", "email", "phone", "iban", "person_name", "address"})

# key names the keyword rules already understand
KNOWN_KEY_RE = re.compile(
    r"(?i)pass|pwd|secret|token|api_?key|apikey|auth|credential|cred(?:s|_|$)|private_?key|access_?key|bearer"
    r"|cookie|session|signature|salt|nonce|hash|digest|checksum|cert|license|licence")

_KEY = r"([A-Za-z_][A-Za-z0-9_.\-]{2,48})"
_SEP = r"[\"']?[^\S\n]{0,3}(?::=|=>|[:=])[^\S\n]{0,3}"
ASSIGN_QUOTED_RE = re.compile(r"(?<![\w.\-])" + _KEY + _SEP + r"(?:\"((?:[^\"\\\n]|\\.){1,400})\"|'((?:[^'\\\n]|\\.){1,400})')")
ASSIGN_BARE_RE = re.compile(r"(?<![\w.\-])" + _KEY + _SEP + r"([^\s\"'`,;(){}\[\]<>|&]{1,400})(?=[\s,;]|$)", re.M)

CODE_EXT = (".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".c", ".h", ".cc", ".cpp",
            ".hpp", ".kt", ".kts", ".swift", ".rs", ".scala", ".m", ".mm", ".pl", ".lua", ".dart", ".vue")

_NOT_LITERAL = re.compile(
    r"(?i)^(?:true|false|null|none|nil|undefined|yes|no|on|off|enabled?|disabled?|default|required|optional"
    r"|string|str|int|integer|bool|boolean|number|float|object|array|bytes|\d+(?:\.\d+)?[a-z%]{0,3})$")
_REFERENCE = re.compile(r"\$\{|\$\(|\{\{|%\(|<[^>\n]{1,60}>|^\$[A-Za-z_]|^%[A-Za-z_]+%$|^@[A-Za-z_]|\*{3,}|x{4,}|\.{3,}", re.I)
_SAME_CHAR = re.compile(r"^(.)\1+$")


def norm_key(key) -> str:
    key = str(key or "").strip().strip("\"'`").lower()
    for sep in ("/", "."):
        if sep in key:
            key = key.rsplit(sep, 1)[1]
    return key.replace("-", "_")


def literal_ok(value: str, min_len: int = 4, max_len: int = 400) -> bool:
    """A literal that could be a credential: not a reference, template, keyword, number or filler."""
    v = value.strip()
    if not (min_len <= len(v) <= max_len) or "\n" in v:
        return False
    if _NOT_LITERAL.match(v) or _REFERENCE.search(v) or _SAME_CHAR.match(v):
        return False
    return True


def assignments(rel: str, text: str):
    """(key, start, end) of literal values assigned to a key in one file; quoted everywhere, bare values
    only outside program code (config, env, docs), where an unquoted token is data and not an expression."""
    out, taken = [], set()
    for m in ASSIGN_QUOTED_RE.finditer(text):
        g = 2 if m.group(2) is not None else 3
        out.append((norm_key(m.group(1)), m.start(g), m.end(g)))
        taken.add(m.start(1))
    if not rel.lower().endswith(CODE_EXT):
        for m in ASSIGN_BARE_RE.finditer(text):
            if m.start(1) not in taken:
                out.append((norm_key(m.group(1)), m.start(2), m.end(2)))
    return out


@register("r3_key_induction")
def r3_key_induction(ctx, cands, params):
    threshold = float(ctx.config.get("threshold", 0.5))
    min_masked = int(params.get("min_masked", 2))
    min_share = float(params.get("min_share", 0.6))
    min_len, max_len = int(params.get("min_len", 4)), int(params.get("max_len", 400))
    score = float(params.get("score", 0.9))
    stop = set(params.get("stop_keys", STOP_KEYS))
    skip_known = bool(params.get("skip_known", True))

    by_file: dict = {}
    for c in cands:
        by_file.setdefault(c.file, []).append(c)
    seen: dict = {}       # key -> [(rel, s, e, masked?, overlapping candidates)]
    for rel, text in ctx.files.items():
        here = by_file.get(rel, [])
        if len(text) > 2_000_000:
            continue
        for key, s, e in assignments(rel, text):
            if not key or key in stop or (skip_known and KNOWN_KEY_RE.search(key)) or not literal_ok(text[s:e], min_len, max_len):
                continue
            over = [c for c in here if c.start < e and s < c.end]
            if any(c.kind in OTHER_KINDS for c in over):
                continue        # hosts, addresses and personal data have their own rules (and public look-alikes)
            masked = any(is_selected(c, threshold) for c in over)
            seen.setdefault(key, []).append((rel, s, e, masked, over))

    added = switched = 0
    learned = []
    for key, rows in seen.items():
        m = sum(1 for r in rows if r[3])
        if m < min_masked or m == len(rows) or m / len(rows) < min_share:
            continue
        learned.append(key)
        for rel, s, e, masked, over in rows:
            if masked:
                continue
            # an explicit keep from a public-value filter wins; agreement-rule and threshold keeps do not
            if any(c.decision == "keep" and "r2_corr" not in c.features and "r2_cal" not in c.features for c in over):
                continue
            if over:
                best = max(over, key=lambda c: (c.end - c.start, c.score))
                best.decision = "mask"
                best.score = max(best.score, score)
                best.features["r3_key"] = key
                if "r3_key_induction" not in best.sources:
                    best.sources.append("r3_key_induction")
                switched += 1
            else:
                text = ctx.files[rel]
                cands.append(Candidate(file=rel, start=s, end=e, value=text[s:e], kind="secret", score=score,
                                       sources=["r3_key_induction"], features={"r3_key": key}, decision="mask"))
                added += 1
    if learned:
        from gateway.pipeline import log
        log(f"r3_key_induction: {len(learned)} keys learned, {added} values added, {switched} switched")
    return cands
