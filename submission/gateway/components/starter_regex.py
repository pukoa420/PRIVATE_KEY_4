"""The starter's regex detector (starter/detectors.py `regex`), split into separate components.

Same regexes and the same filters as the starter; only restructured. Defaults reproduce the starter;
the extra params are opt-in.

  known_tokens     KNOWN token formats (AWS, GitHub, Slack, Stripe, Google, GitLab, JWT)
  keyword_assign   keyword = value  (password / token / api_key / secret / ... assignments)
  url_credentials  scheme://user:PASSWORD@host
  pem_body         body lines of -----BEGIN ... PRIVATE KEY----- blocks, one group per block
"""
from __future__ import annotations

import re

from gateway.registry import register

KNOWN = [
    r"AKIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{30,}",
    r"github_pat_[A-Za-z0-9_]{30,}",
    r"xox[abprs]-[A-Za-z0-9-]{10,}",
    r"sk_(?:live|test)_[A-Za-z0-9]{10,}",
    r"AIza[0-9A-Za-z_\-]{30,}",
    r"glpat-[A-Za-z0-9_\-]{20}",
    r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
]
KNOWN_RE = re.compile("|".join(KNOWN))
KEYWORD_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|pass|secret|token|api[_\-]?key|apikey|auth|credential|private[_\-]?key|"
    r"access[_\-]?key|client[_\-]?secret|salt|nonce)[\w\-]*[\"']?\s*(?::=|=>|[:=])\s*[\"']?([^\s\"',;`)\]}]{4,})")
# same as KEYWORD_RE but the separator may not cross a line break (opt-in: params.same_line)
KEYWORD_SAME_LINE_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|pass|secret|token|api[_\-]?key|apikey|auth|credential|private[_\-]?key|"
    r"access[_\-]?key|client[_\-]?secret|salt|nonce)[\w\-]*[\"']?[^\S\n]*(?::=|=>|[:=])[^\S\n]*[\"']?"
    r"([^\s\"',;`)\]}]{4,})")
URL_CRED_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/@\"']+:([^\s@/\"']{3,})@", re.I)
PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\n(.*?)\n-----END", re.S)
PEM_CRLF_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n(.*?)\r?\n-----END", re.S)
PLACEHOLDER_LIKE = re.compile(r"^(?:<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*|x+|\*+|\.\.\.|null|none|true|false|"
                              r"changeme|your[_\-].*|example.*)$", re.I)

CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala",
            ".swift", ".rs", ".c", ".cc", ".cpp", ".h", ".json"}

KEYWORD_KIND = [
    (re.compile(r"(?i)^(?:private[_\-]?key)"), "private_key"),
    (re.compile(r"(?i)^(?:password|passwd|pwd|pass)"), "password"),
    (re.compile(r"(?i)^(?:api[_\-]?key|apikey|access[_\-]?key)"), "api_key"),
    (re.compile(r"(?i)^token"), "token"),
]


def suffix(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def known_kind(tok: str) -> str:
    if tok.startswith(("AKIA", "AIza", "sk_")):
        return "api_key"
    return "token"


def keyword_kind(match_text: str) -> str:
    for rx, kind in KEYWORD_KIND:
        if rx.match(match_text):
            return kind
    return "secret"


@register("known_tokens")
def known_tokens(ctx, cands, params):
    """Known token formats anywhere in the text. params: score (0.9)."""
    score = float(params.get("score", 0.9))
    for rel, text in ctx.files.items():
        for m in KNOWN_RE.finditer(text):
            cands.append(ctx.candidate(rel, m.start(), m.end(), kind=known_kind(m.group(0)), score=score,
                                       source="known_tokens"))
    return cands


def _value_ok(v: str) -> bool:
    return not ("(" in v or v.endswith("\\") or PLACEHOLDER_LIKE.match(v))


@register("keyword_assign")
def keyword_assign(ctx, cands, params):
    """keyword (=|:|:=|=>) value. In code files an unquoted value is an identifier and skipped.
    params: score (0.8), code_requires_quote (true), same_line (false: starter behaviour, the separator may
    cross a newline), code_ext (list, default = starter CODE_EXT)."""
    score = float(params.get("score", 0.8))
    rx = KEYWORD_SAME_LINE_RE if params.get("same_line", False) else KEYWORD_RE
    code_ext = set(params.get("code_ext", CODE_EXT))
    need_quote = bool(params.get("code_requires_quote", True))
    for rel, text in ctx.files.items():
        in_code = suffix(rel) in code_ext
        for m in rx.finditer(text):
            v = m.group(1)
            if not _value_ok(v):
                continue
            if need_quote and in_code and text[m.start(1) - 1] not in "\"'":
                continue
            cands.append(ctx.candidate(rel, m.start(1), m.end(1), kind=keyword_kind(m.group(0)), score=score,
                                       source="keyword_assign", features={"key": m.group(0)[:m.start(1) - m.start()]}))
    return cands


_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")


def url_cred_matches(text: str):
    """Same matches as URL_CRED_RE.finditer(text), but anchored on '://' so it stays linear: the plain
    finditer re-scans a long [a-z0-9+.-] run from every start position (quadratic on hex dumps)."""
    last_end, i = 0, text.find("://")
    while i >= 0:
        if i >= last_end:
            q = i
            while q > last_end and text[q - 1] in _SCHEME_CHARS:
                q -= 1
            while q < i and not text[q].isalpha():
                q += 1                      # the scheme must start with a letter
            if q < i:
                m = URL_CRED_RE.match(text, q)
                if m:
                    yield m
                    last_end = m.end()
        i = text.find("://", i + 1)


@register("url_credentials")
def url_credentials(ctx, cands, params):
    """Password part of scheme://user:password@host. params: score (0.9)."""
    score = float(params.get("score", 0.9))
    for rel, text in ctx.files.items():
        if "://" not in text:
            continue
        for m in url_cred_matches(text):
            v = m.group(1)
            if not _value_ok(v):
                continue
            cands.append(ctx.candidate(rel, m.start(1), m.end(1), kind="url_credential", score=score,
                                       source="url_credentials"))
    return cands


@register("pem_body")
def pem_body(ctx, cands, params):
    """Every non-blank body line of a PEM private key block, one group per block (masked together).
    params: score (0.95), crlf (false: starter behaviour, only \\n line ends)."""
    score = float(params.get("score", 0.95))
    rx = PEM_CRLF_RE if params.get("crlf", False) else PEM_RE
    for rel, text in ctx.files.items():
        if "PRIVATE KEY-----" not in text or "-----END" not in text:
            continue
        for m in rx.finditer(text):
            off = m.start(1)
            group = f"pem:{rel}:{m.start()}"
            for line in m.group(1).split("\n"):
                if line.strip():
                    cands.append(ctx.candidate(rel, off, off + len(line), kind="pem", score=score,
                                               source="pem_body", group=group))
                off += len(line) + 1
    return cands
