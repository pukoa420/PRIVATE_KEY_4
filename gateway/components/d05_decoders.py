"""D-05 decoders: find literals that look encoded, decode them (recursively, bounded depth), re-check the
decoded text, and if it is secret mask the ORIGINAL encoded span (or every fragment of it, as one group).

  d05_decode   generator. Encodings: base64 (std + urlsafe), base32, hex, percent-encoding, \\x / \\u escape
               runs, char-code / byte lists (String.fromCharCode, bytes([...]), []byte{...}, new byte[]{...},
               0x.. lists, 'c', 'h', 'a', 'r' lists), split base64 literals that only decode when joined.

Decoded-text test (own rules, written for this component):
  - known token formats (prefix-typed keys, JWT-ish, PASETO/PASERK, PEM header)
  - keyword assignment inside the decoded text (password=..., "token": "...")
  - user:password pair (exactly one colon, a non-trivial password part)
  - random-token shape (no whitespace, letters and digits, enough distinct characters)
  - with a secret-ish keyword on the line before the literal: any short single-token printable value
  - params.loose_min_len > 0: any encoded single token of that length with mixed character classes
Harmless decodings (MIME types, header names, cursors like user:123:offset:4, typed ids, JSON without
credential keys, natural-language text, paths, markup, URLs without credentials) stay unmasked.
Char-code lists are masked number by number (the masker only allows whole numeric literals in code), as one
group; two lists on consecutive lines are also judged joined (split fromCharCode constants).
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from urllib.parse import unquote

from gateway.registry import register

# ------------------------------------------------------------------ decoded-text test

_KNOWN_DECODED = re.compile(
    r"(?:\bAKIA[0-9A-Z]{12,}|\bASIA[0-9A-Z]{12,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{8,}|\b[sr]k_(?:live|test)_[A-Za-z0-9]{8,}|\bAIza[0-9A-Za-z_\-]{20,}"
    r"|\bglpat-[A-Za-z0-9_\-]{16,}|\beyJ[A-Za-z0-9_\-]{16,}|\bk[1-4]\.(?:local|public|secret|lid|pid|sid|"
    r"local-wrap|secret-wrap|local-pw|secret-pw|seal)\.[A-Za-z0-9_\-.]{8,}|\bv[1-4]\.(?:local|public)\."
    r"[A-Za-z0-9_\-.]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY|\bnpm_[A-Za-z0-9]{20,}|\bSG\.[\w\-]{16,}\.[\w\-]{16,}"
    r"|\bhf_[A-Za-z0-9]{20,}|\bAC[0-9a-f]{32}\b|\bsq0[a-z]{3}-[\w\-]{16,})")
_KEYWORD_IN_DECODED = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|credential|private[_\-]?key|"
    r"access[_\-]?key|client[_\-]?secret|consumer[_\-]?key|nonce|salt)[\w\-]*[\"']?\s*(?::=|=>|[:=])\s*[\"']?"
    r"([^\s\"',;`)\]}]{4,})")
_URL_CRED = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/@\"']+:([^\s@/\"']{3,})@", re.I)
_USER_PASS = re.compile(r"^([^\s:@/]{1,64}):([^\s:]{4,128})$")
# secret-ish words in the code that leads up to the literal (variable / key / header name)
_CONTEXT_KW = re.compile(
    r"(?i)(?:pass|pwd|secret|token|key|auth|cred|bearer|basic|signing|salt|nonce|private|session|cookie|"
    r"api|login|cert|hmac)")
_MIME = re.compile(r"^(?:application|text|image|audio|video|multipart|font)/[\w.+\-]+", re.I)
_VERSION = re.compile(r"^v?\d+(?:\.\d+)+")
_CURSOR = re.compile(r"^[A-Za-z_\-]+[:=]\d+(?:[:;,|/][\w\-]+)*$")
_WORDS = re.compile(r"[A-Za-z\u00c0-\u024f]{2,}")
_TYPED_ID = re.compile(r"^(?:\d{1,4}:[A-Z][A-Za-z]+\d+|[A-Z][A-Za-z]+\d{5,})(?::(?:[0-9a-fA-F]{6,64}|[A-Za-z]{2,}\d*|\d+))*$")
_PATHLIKE = re.compile(r"(?:^|/)\.\.?/|^/|[a-z]{2,}/[a-z]{2,}|\\[A-Za-z]{2,}\\")
_PCT_LEFT = re.compile(r"%[0-9A-Fa-f]{2}")
_HEADER_NAME = re.compile(r"^(?:X-)?[A-Z][a-z]+(?:-[A-Z]?[a-z]+)+$")
_PUBLIC_KW = re.compile(r"(?i)publickeytoken")
_DOTTED = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){2,}$")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for ch in s if ch.isprintable() or ch in "\t") / len(s)


def _entropy(s: str) -> float:
    n = len(s)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _harmless(d: str) -> bool:
    t = d.strip()
    if _MIME.match(t) or _VERSION.match(t) or _CURSOR.match(t):
        return True
    low = t.lower()
    if low.startswith(("http://", "https://", "/", "get ", "post ", "get/", "post/")) and not _URL_CRED.search(t):
        return True
    if t[:1] in "{[" and not _KEYWORD_IN_DECODED.search(t):
        return True                                      # JSON / list without credential keys
    if " " in t:
        words = t.split()
        if len(words) >= 3 or (len(words) >= 2 and all(_WORDS.fullmatch(w.strip(".,!?")) for w in words)):
            return True                                  # natural-language text
    if ";" in t and "=" in t and not _KEYWORD_IN_DECODED.search(t):
        return True                                      # header parameters: text/plain;charset=utf-8
    if len(t) >= 6 and sum(1 for a, b in zip(t, t[1:]) if ord(b) - ord(a) in (1, 0)) >= 0.6 * (len(t) - 1):
        return True                                      # runs: ABCDEFG..., 012345, aaaaaa
    if _TYPED_ID.match(t):
        return True                                      # opaque typed ids: 010:Repository1234, User77
    if "<" in t and ">" in t:
        return True                                      # markup / payload snippets
    if _PATHLIKE.search(t) or len(_PCT_LEFT.findall(t)) >= 2:
        return True                                      # paths, traversal strings, still-encoded text
    if _DOTTED.match(t):
        return True                                      # dotted names: Vendor.Web.UI.Dialog
    if _HEADER_NAME.match(t):
        return True                                      # header / title-case names: Content-Type, X-Request-Id
    return False


def _transitions(s: str) -> int:
    cls = ["d" if ch.isdigit() else "a" if ch.isalpha() else "o" for ch in s]
    return sum(1 for a, b in zip(cls, cls[1:]) if a != b)


def _token_shape(d: str, min_len: int) -> bool:
    if len(d) < min_len or any(ch.isspace() for ch in d):
        return False
    has_d = any(ch.isdigit() for ch in d)
    has_a = any(ch.isalpha() for ch in d)
    if not (has_d and has_a):
        return False
    if len(set(d)) < max(6, len(d) // 4) or _transitions(d) < 2:
        return False
    return _entropy(d) >= 3.0


LOOSE = {"min_len": 0}


def judge_decoded(d: str, context: bool, min_token_len: int = 12) -> tuple:
    """(is_secret, kind, score) for decoded text d. context: a secret-ish keyword leads up to the literal."""
    if not d or _printable_ratio(d) < 0.97:
        return False, "", 0.0
    t = d.strip()
    if len(t) < 4:
        return False, "", 0.0
    if _KNOWN_DECODED.search(t):
        return True, "token", 0.9
    if _URL_CRED.search(t):
        return True, "url_credential", 0.9
    km = _KEYWORD_IN_DECODED.search(t)
    if km and not t.startswith(("{\"alg\"", "{\"typ\"")) and not _PUBLIC_KW.match(t, max(0, km.start() - 9)):
        return True, "secret", 0.85
    if _harmless(t):
        return False, "", 0.0
    m = _USER_PASS.match(t)
    if m:
        pw = m.group(2)
        if not pw.isdigit() and not m.group(1).isdigit() and len(set(pw)) >= 4 and not _VERSION.match(pw) \
                and ("/" not in pw or context):
            return True, "password", 0.85
        return False, "", 0.0
    if _token_shape(t, min_token_len):
        return True, "secret", 0.8
    if context and 6 <= len(t) <= 128 and not any(ch.isspace() for ch in t) and len(set(t)) >= 4:
        return True, "password", 0.75
    if LOOSE["min_len"] and LOOSE["min_len"] <= len(t) <= 100 and not any(ch.isspace() for ch in t):
        lo, up = any(ch.islower() for ch in t), any(ch.isupper() for ch in t)
        dg, sy = any(ch.isdigit() for ch in t), any(not ch.isalnum() for ch in t)
        if (lo + up + dg + sy >= 3 or (dg and (lo or up))) and len(set(t)) >= 5:
            return True, "password", 0.7              # an encoded single token that is not a known harmless shape
    return False, "", 0.0


# ------------------------------------------------------------------ decoders (bytes -> text or None)

def _text(b: bytes):
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if _printable_ratio(s) >= 0.97 else None


def dec_b64(tok: str):
    t = tok.rstrip("=")
    if len(t) % 4 == 1:
        return None
    t = t.replace("-", "+").replace("_", "/") + "=" * (-len(t) % 4)
    try:
        return _text(base64.b64decode(t, validate=True))
    except (binascii.Error, ValueError):
        return None


def dec_b32(tok: str):
    t = tok.rstrip("=")
    t += "=" * (-len(t) % 8)
    try:
        return _text(base64.b32decode(t))
    except (binascii.Error, ValueError):
        return None


def dec_hex(tok: str):
    if len(tok) % 2:
        return None
    try:
        return _text(bytes.fromhex(tok))
    except ValueError:
        return None


def _looks_b64(tok: str) -> bool:
    core = tok.rstrip("=")
    if len(core) < 12:
        return False
    up = sum(ch.isupper() for ch in core)
    lo = sum(ch.islower() for ch in core)
    dg = sum(ch.isdigit() for ch in core)
    return up > 0 and lo > 0 and (dg > 0 or len(core) >= 16)


def decode_token(tok: str, depth: int = 0, max_depth: int = 2) -> list:
    """All plausible decodings of tok: [(encoding, text)], recursing into decoded text that is itself a
    single encoded token (base64 of base64, base64 of hex, ...). The last element of a chain is final."""
    out = []
    cands = []
    if len(tok) >= 16 and len(tok) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", tok):
        cands.append(("hex", dec_hex))
    if len(tok) >= 16 and re.fullmatch(r"[A-Z2-7]+=*", tok):
        cands.append(("b32", dec_b32))
    if _looks_b64(tok) and re.fullmatch(r"[A-Za-z0-9+/_\-]+=*", tok):
        cands.append(("b64", dec_b64))
    for enc, fn in cands:
        d = fn(tok)
        if d is None or d == tok:
            continue
        out.append((enc, d))
        s = d.strip()
        if depth + 1 < max_depth and s and " " not in s and len(s) >= 16:
            for enc2, d2 in decode_token(s, depth + 1, max_depth):
                out.append((enc + "+" + enc2, d2))
        break
    return out


# ------------------------------------------------------------------ span finders

_B64_TOK = re.compile(r"(?<![A-Za-z0-9+/=_\-.%\\$])[A-Za-z0-9+/_\-]{12,}={0,6}(?![A-Za-z0-9+/=_\-\\])")
_PCT_RUN = re.compile(r"(?<![\w%])[\w.~+\-!*()']*(?:%[0-9A-Fa-f]{2}[\w.~+\-!*()']*){3,}")
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_UNI_ESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")
_NUM = r"(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})"
_NUM_LIST = re.compile(rf"(?<![\w.]){_NUM}(?:\s*,\s*{_NUM}){{5,}}(?![\w.])")
_NUM_ONE = re.compile(_NUM)
_CHAR_LIST = re.compile(r"'(?:[^'\\\n]|\\.)'(?:\s*,\s*'(?:[^'\\\n]|\\.)'){5,}")
_CHAR_ONE = re.compile(r"'((?:[^'\\\n]|\\.))'")
_STR_LIT = re.compile(r"\"([A-Za-z0-9+/_\-]{6,}={0,2})\"|'([A-Za-z0-9+/_\-]{6,}={0,2})'")


def _context(ctx, rel: str, s: int, back: int = 80) -> bool:
    ls, _ = ctx.line_bounds(rel, s)
    lead = ctx.files[rel][max(ls, s - back):s]
    return bool(_CONTEXT_KW.search(lead))


@register("d05_decode")
def d05_decode(ctx, cands, params):
    """params: encodings (list, default all), min_token_len (12), max_depth (2), split_b64 (true),
    max_tok_len (8192), context_back (80)."""
    encs = set(params.get("encodings", ["b64", "b32", "hex", "pct", "esc", "numlist", "charlist"]))
    min_tok = int(params.get("min_token_len", 12))
    LOOSE["min_len"] = int(params.get("loose_min_len", 0))
    max_depth = int(params.get("max_depth", 2))
    split_b64 = bool(params.get("split_b64", True))
    max_tok_len = int(params.get("max_tok_len", 8192))
    back = int(params.get("context_back", 80))
    n_group = 0

    def add(rel, spans, kind, score, enc, decoded):
        nonlocal n_group
        n_group += 1
        group = f"d05:{rel}:{spans[0][0]}:{n_group}" if len(spans) > 1 else ""
        for s, e in spans:
            cands.append(ctx.candidate(rel, s, e, kind=kind, score=score, source="d05_decode", group=group,
                                       features={"encoding": enc, "decoded_len": len(decoded)}))

    for rel, text in ctx.files.items():
        if "b64" in encs or "b32" in encs or "hex" in encs:
            for m in _B64_TOK.finditer(text):
                tok = m.group(0)
                if len(tok) > max_tok_len:
                    continue
                chain = decode_token(tok, 0, max_depth)
                chain = [(enc, d) for enc, d in chain if enc.split("+")[0] in encs]
                if not chain:
                    continue
                ctxkw = _context(ctx, rel, m.start(), back)
                for enc, d in reversed(chain):          # innermost decoding first
                    ok, kind, score = judge_decoded(d, ctxkw, min_tok)
                    if ok:
                        add(rel, [(m.start(), m.end())], kind, score, enc, d)
                        break
        if "pct" in encs and "%" in text:
            for m in _PCT_RUN.finditer(text):
                tok = m.group(0)
                if len(tok) > max_tok_len or tok.count("%") < 3:
                    continue
                try:
                    d = unquote(tok, errors="strict")
                except UnicodeDecodeError:
                    continue
                if d == tok or not d.isascii() or (any(ch in d for ch in "&=?") and not _KEYWORD_IN_DECODED.search(d)):
                    continue                            # percent-encoded non-ASCII = file names, queries
                ctxkw = _context(ctx, rel, m.start(), back)
                if 3 * tok.count("%") < 0.75 * len(tok) and not ctxkw:
                    continue                            # partly encoded runs are URLs unless a keyword leads
                ok, kind, score = judge_decoded(d, ctxkw, min_tok)
                if ok:
                    add(rel, [(m.start(), m.end())], kind, score, "pct", d)
        if "esc" in encs and "\\" in text:
            for rx, enc in ((_HEX_ESC, "xesc"), (_UNI_ESC, "uesc")):
                for m in rx.finditer(text):
                    raw = m.group(0)
                    try:
                        if enc == "xesc":
                            d = _text(bytes(int(raw[i + 2:i + 4], 16) for i in range(0, len(raw), 4)))
                        else:
                            d = "".join(chr(int(raw[i + 2:i + 6], 16)) for i in range(0, len(raw), 6))
                            d = d.encode("utf-16", "surrogatepass").decode("utf-16")
                    except (ValueError, UnicodeError):
                        continue
                    if not d:
                        continue
                    ok, kind, score = judge_decoded(d, _context(ctx, rel, m.start(), back), min_tok)
                    if ok:
                        add(rel, [(m.start(), m.end())], kind, score, enc, d)
        if "numlist" in encs and "," in text and params.get("pair_lists", True):
            _pair_numlists(ctx, rel, text, add, min_tok, back)
        if "numlist" in encs and "," in text:
            for m in _NUM_LIST.finditer(text):
                nums = [(n.start() + m.start(), n.end() + m.start(), n.group(0)) for n in _NUM_ONE.finditer(m.group(0))]
                try:
                    vals = [int(v, 16) if v[:2].lower() == "0x" else int(v) for _, _, v in nums]
                except ValueError:
                    continue
                if any(v > 255 for v in vals):
                    continue
                d = _text(bytes(vals))
                if d is None or "\n" in d or len(d) > 256:
                    continue                            # multi-line blobs / tables are data, not one value
                ok, kind, score = judge_decoded(d, _context(ctx, rel, m.start(), back), min(min_tok, 8))
                if ok:
                    add(rel, [(s, e) for s, e, _ in nums], kind, score, "numlist", d)
        if "charlist" in encs and "'" in text:
            for m in _CHAR_LIST.finditer(text):
                parts = [(c.start(1) + m.start(), c.end(1) + m.start(), c.group(1)) for c in _CHAR_ONE.finditer(m.group(0))]
                if any(p[2].startswith("\\") for p in parts) or len(parts) > 64:
                    continue                            # escaped chars / long tables: lookup data
                d = "".join(p[2] for p in parts)
                if sum(ch.isalnum() for ch in d) < 0.8 * len(d):
                    continue
                ok, kind, score = judge_decoded(d, _context(ctx, rel, m.start(), back), min(min_tok, 8))
                if ok:
                    add(rel, [(s, e) for s, e, _ in parts], kind, score, "charlist", d)
        if split_b64 and "b64" in encs:
            _split_b64(ctx, rel, text, add, min_tok, back)
    return cands


def _split_b64(ctx, rel, text, add, min_tok, back):
    """Two base64-alphabet string literals within 2 lines of each other that decode only when joined."""
    lits = []
    for m in _STR_LIT.finditer(text):
        g = 1 if m.group(1) is not None else 2
        lits.append((m.start(g), m.end(g), m.group(g)))
    for i in range(len(lits) - 1):
        s1, e1, a = lits[i]
        s2, e2, b = lits[i + 1]
        if text.count("\n", e1, s2) > 2 or len(a) + len(b) < 16:
            continue
        if dec_b64(a) is not None and dec_b64(b) is not None:
            continue                                # each decodes on its own: handled by the main pass
        joined = a + b
        if not _looks_b64(joined):
            continue
        d = dec_b64(joined)
        if d is None:
            continue
        ctxkw = _context(ctx, rel, s1, back) or _context(ctx, rel, s2, back)
        ok, kind, score = judge_decoded(d, ctxkw, min_tok)
        if ok:
            add(rel, [(s1, e1), (s2, e2)], kind, score, "b64-split", d)


_NUM_LIST_SHORT = re.compile(rf"(?<![\w.]){_NUM}(?:\s*,\s*{_NUM}){{2,}}(?![\w.])")


def _numlist_vals(text, m):
    nums = [(n.start() + m.start(), n.end() + m.start(), n.group(0)) for n in _NUM_ONE.finditer(m.group(0))]
    vals = [int(v, 16) if v[:2].lower() == "0x" else int(v) for _, _, v in nums]
    if any(v < 32 or v > 126 for v in vals):
        return None, None
    return nums, bytes(vals).decode("ascii")


def _pair_numlists(ctx, rel, text, add, min_tok, back):
    """Char-code lists split over consecutive lines (const a = fromCharCode(..); const b = ...; a + b):
    judge the joined text, mask every number of both lists as one group."""
    runs = []
    for m in _NUM_LIST_SHORT.finditer(text):
        nums, d = _numlist_vals(text, m)
        if nums is None:
            continue
        runs.append((m.start(), m.end(), nums, d))
    for i in range(len(runs) - 1):
        s1, e1, n1, d1 = runs[i]
        s2, e2, n2, d2 = runs[i + 1]
        if text.count("\n", e1, s2) != 1:
            continue
        d = d1 + d2
        ok, kind, score = judge_decoded(d, _context(ctx, rel, s1, back) or _context(ctx, rel, s2, back),
                                        min(min_tok, 8))
        if ok:
            add(rel, [(s, e) for s, e, _ in n1 + n2], kind, score, "numlist-pair", d)
