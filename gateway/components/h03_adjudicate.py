"""H-03: Mellum2 adjudicates the single-detector candidates that r2_corroborate demoted.

r2_corroborate sets decision "keep" on every undecided candidate proposed by only ONE broad family (kw,
d04_random, d08_config_parse, d11, d12_cluster_partners) and records that in features["r2_corr"]. Those
lone candidates hold most of the recall the corroboration rule gives up (R2-00-all recall 0.936 vs
R2-01-tuned 0.828 on blind) but also most of the decoys. This step asks Mellum2 about exactly them:

  h03_adjudicate   put right after r2_corroborate.
    1. Take the candidates r2_corroborate demoted (decision "keep" and "r2_corr" in features), one line,
       score >= min_score.
    2. Dedupe by value: one question per distinct value, the verdict applies to every demoted occurrence.
    3. Priority = expected points: score (the engine's P(secret)) x disguise weight (2.0 when the value
       looks disguised: encoded as base64/hex, mentioned in a comment, or under a key name that does not
       say "secret"; disguised secrets count twice in the weighted recall) x a small bonus for repeated
       values. Highest first, so the simulated official budget goes where it moves the most points.
    4. Prompt: the H-01 few-shot numbered prompt (same text and item format as exp/H-01-verify-v2 and
       exp/R2-H-hybrid: SAFE/SECRET examples, the line before, the line itself and the line after,
       answer `N: SECRET|SAFE`), thinking ON (the official endpoint thinks). Same prompt_version, so an
       identical batch is a cache hit.
    5. SECRET -> decision "mask". SAFE or no verdict -> decision stays "keep".

Fail-open on purpose: "no verdict" keeps the engine's decision (keep). These candidates are the ones the
deterministic engine already decided NOT to mask, so with Mellum off or out of budget the config is exactly
its parent R2-01-tuned. Mellum can only ADD masks here, never remove one.

Every regex here is hand-written; no dev values.
"""
from __future__ import annotations

import base64
import binascii
import re

from gateway.pipeline import log
from gateway.registry import register

# --------------------------------------------------------------------------------------------------- prompt
# Same text and item format as H-01 (gateway/components/h01_verify2.py on exp/H-01-verify-v2) and R2-H
# (gateway/components/r2h_router.py on exp/R2-H-hybrid); with the same prompt_version an identical batch is a
# cache hit.

PROMPT_HEADER = """You review values found in a source code repository before the code is sent to an external AI service.
For each numbered candidate decide whether the exact quoted value must be hidden.

SECRET = a real credential or private data: password, passphrase, API key, access token, signing or session
secret, private key material, a credential inside a URL, an internal hostname or private IP address, personal
data of a real person (name, personal email, phone number, IBAN). A value stays SECRET when it is base64 or hex
encoded, split, stored under an unusual variable name, or only mentioned in a comment.
SAFE = not sensitive: hashes and digests (git commit ids, sha256/sha512 checksums, integrity fields), UUIDs and
request ids, version numbers, file paths and URL paths, public hostnames, variable and environment variable
names, template placeholders, documented example values, public keys and certificates, publishable or site
keys, OAuth client ids, pagination cursors, campaign, product or resource names.

Examples (not part of the task):
value 'c0ffee12d4e5f60718293a4b5c6d7e8f90a1b2c3' in `git checkout c0ffee12d4e5f60718293a4b5c6d7e8f90a1b2c3` -> SAFE
value '3f2b8c1e-9d4a-4e7b-a1c2-5d6e7f8a9b0c' in `"requestId": "3f2b8c1e-9d4a-4e7b-a1c2-5d6e7f8a9b0c"` -> SAFE
value 'autumn-promo-2025' in `campaign_slug: autumn-promo-2025` -> SAFE
value 'api.github.com' in `BASE = "https://api.github.com/repos"` -> SAFE
value '<your-token-here>' in `token: <your-token-here>` -> SAFE
value 'Xk9vQ2mT7pLr4wZs8bNe' in `relay_phrase: 'Xk9vQ2mT7pLr4wZs8bNe'` -> SECRET
value 'cGFzc3dvcmQ6aHVudGVyMjAyNQ==' in `AUTH_BLOB=cGFzc3dvcmQ6aHVudGVyMjAyNQ==` -> SECRET
value 'qmzvtrkwplxbdhgn' in `# temp admin login is qmzvtrkwplxbdhgn` -> SECRET
value 'db-primary.corp.internal' in `host = "db-primary.corp.internal"` -> SECRET

Answer with exactly one line per candidate, `N: SECRET` or `N: SAFE`, nothing else.

"""


def _clip(line: str, col: int, width: int) -> str:
    line = line.rstrip("\r")
    if len(line) <= width:
        return line
    lo = max(0, min(col - width // 3, len(line) - width))
    return line[lo:lo + width]


def make_item(ctx, c, width: int = 160) -> dict:
    """value + 3 context lines (previous, the line itself, next), each clipped around the value."""
    text = ctx.files[c.file]
    ls, le = ctx.line_bounds(c.file, c.start)
    col = c.start - ls
    prev_line = next_line = ""
    if ls > 0:
        ps, pe = ctx.line_bounds(c.file, ls - 1)
        prev_line = _clip(text[ps:pe], col, width)
    if le < len(text):
        ns, ne = ctx.line_bounds(c.file, le + 1)
        next_line = _clip(text[ns:ne], col, width)
    return {"file": c.file, "value": c.value[:120], "line": _clip(text[ls:le], col, width),
            "prev": prev_line, "next": next_line}


def build_prompt(items, header: str = PROMPT_HEADER) -> str:
    out = [header]
    cur = None
    for n, it in enumerate(items, 1):
        if it["file"] != cur:
            out.append(f"file: {it['file']}\n")
            cur = it["file"]
        out.append(f"{n}: value {it['value']!r}\n")
        if it.get("prev", "").strip():
            out.append(f"   | {it['prev']}\n")
        out.append(f"   > {it['line']}\n")
        if it.get("next", "").strip():
            out.append(f"   | {it['next']}\n")
    return "".join(out)


# --------------------------------------------------------------------------------------------------- priority

COMMENT_RE = re.compile(r"^\s*(?:#|//|/\*|\*|--|;|<!--|%|rem\b)", re.I)
TRAILING_COMMENT_RE = re.compile(r"(?:\s#\s|\s//\s|/\*)")
SECRET_KEY_RE = re.compile(
    r"(?i)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|apikey|auth|credential|private[_\-]?key|"
    r"access[_\-]?key|bearer|cred)")
B64_RE = re.compile(r"^[A-Za-z0-9+/_\-]{12,}={0,2}$")
HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){6,}$")


def _printable(raw: bytes) -> bool:
    if not raw:
        return False
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    good = sum(1 for ch in s if ch.isprintable() or ch in "\t\n")
    return good / len(s) >= 0.95


def looks_encoded(v: str) -> bool:
    """base64 or hex that decodes to readable text (an encoded credential, not a random digest)."""
    if HEX_RE.match(v):
        try:
            return _printable(binascii.unhexlify(v))
        except (binascii.Error, ValueError):
            return False
    if B64_RE.match(v):
        s = v.replace("-", "+").replace("_", "/")
        s += "=" * (-len(s) % 4)
        try:
            return _printable(base64.b64decode(s, validate=True))
        except (binascii.Error, ValueError):
            return False
    return False


def looks_disguised(ctx, c) -> bool:
    """Disguised secrets weigh 2 in the recall: encoded value, value in a comment, or a key/line without any
    credential word (renamed / camouflaged)."""
    if looks_encoded(c.value):
        return True
    ls, le = ctx.line_bounds(c.file, c.start)
    line = ctx.files[c.file][ls:le]
    before = line[:c.start - ls]
    if COMMENT_RE.match(line) or TRAILING_COMMENT_RE.search(before):
        return True
    return not SECRET_KEY_RE.search(before)


def is_demoted(c) -> bool:
    return c.decision == "keep" and "r2_corr" in c.features


@register("h03_adjudicate")
def h03_adjudicate(ctx, cands, params):
    """params: min_score (0.0: every demoted candidate), disguise_weight (2.0), batch_size (20),
    prompt_version ("h01-verify2-v1"), line_width (160), max_items (0 = all), max_len (200: longer values are
    not asked)."""
    min_score = float(params.get("min_score", 0.0))
    dw = float(params.get("disguise_weight", 2.0))
    max_len = int(params.get("max_len", 200))
    width = int(params.get("line_width", 160))

    todo = [c for c in cands if is_demoted(c) and c.score >= min_score and "\n" not in c.value
            and 0 < len(c.value) <= max_len]
    for c in todo:
        c.features["h03_demoted"] = 1
    client = getattr(ctx, "mellum", None)
    if not todo or client is None:
        log(f"h03_adjudicate: {len(todo)} demoted candidates, Mellum {'off' if client is None else 'idle'}")
        return cands

    by_value: dict = {}
    for c in todo:
        by_value.setdefault(c.value, []).append(c)
    values = list(by_value)
    items, prio = [], []
    for v in values:
        group = by_value[v]
        rep = max(group, key=lambda c: c.score)
        disguised = any(looks_disguised(ctx, c) for c in group)
        p = max(c.score for c in group)
        prio.append(max(0.01, p) * (dw if disguised else 1.0) * (1.0 + 0.1 * min(5, len(group) - 1)))
        items.append(make_item(ctx, rep, width))
    max_items = int(params.get("max_items", 0))
    if max_items and len(values) > max_items:
        keep = sorted(sorted(range(len(values)), key=lambda i: -prio[i])[:max_items])
        values = [values[i] for i in keep]
        items = [items[i] for i in keep]
        prio = [prio[i] for i in keep]

    from gateway.mellum import parse_numbered
    verdicts = client.judge(items, prompt_version=str(params.get("prompt_version", "h01-verify2-v1")),
                            build_prompt=build_prompt, parse=parse_numbered,
                            batch_size=int(params.get("batch_size", 20)), priority=prio)
    n_secret = n_safe = n_none = n_masked = 0
    for v, verdict in zip(values, verdicts):
        verdict = verdict.strip().upper() if isinstance(verdict, str) else ""
        for c in by_value[v]:
            if verdict:
                c.features["mellum"] = verdict
                if "h03_adjudicate" not in c.sources:
                    c.sources.append("h03_adjudicate")
            if verdict == "SECRET":
                c.decision = "mask"
                n_masked += 1
        if verdict == "SECRET":
            n_secret += 1
        elif verdict == "SAFE":
            n_safe += 1
        else:
            n_none += 1
    log(f"h03_adjudicate: {len(todo)} demoted, {len(values)} distinct asked, {n_secret} SECRET "
        f"({n_masked} spans masked), {n_safe} SAFE, {n_none} no verdict "
        f"(sim budget left {client.remaining_s():.0f}s)")
    return cands
