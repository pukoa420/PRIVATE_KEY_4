"""D-12: secrets in comments / docs, and credential clusters.

  d12_comment_secrets   per-language comment and docstring parser (line comments, block comments, Python
                        docstrings, prose lines of docs); inside a comment that talks about credentials it
                        proposes the value that follows an introducer ("is", "was", "->", ":", "=" ...) and any
                        strongly random token. Hand-written vocabulary and shape rules, no phrase list.
  d12_cluster_partners  a detected credential pulls in its partners: the host / IP of the same URL, the
                        host-like arguments of the same call (and the password of a positional
                        connect(host, port, user, password) call), the HOST / SERVER / ENDPOINT keys of the same
                        config block. Only hosts and IPs are proposed (user names and database names are not
                        sensitive in the task definition). Public, documentation and loopback hosts are skipped.
  d12_propagate_strict  value propagation restricted to strong values (random-looking, not identifiers).
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

from gateway.pipeline import is_selected
from gateway.registry import register

# ------------------------------------------------------------------ comment parsing

HASH_EXT = {".py", ".pyw", ".yml", ".yaml", ".sh", ".bash", ".zsh", ".rb", ".conf", ".cfg", ".ini", ".properties",
            ".toml", ".env", ".pl", ".pm", ".r", ".mk", ".tf", ".ps1", ".cmake", ".nix", ".dockerfile",
            ".gitignore", ".service", ".rake", ".gemspec", ".jl", ".ex", ".exs", ".coffee", ".bzl", ".hcl",
            ".nginx", ".htaccess", ".pp", ".fish"}
SLASH_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".java", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
             ".go", ".cs", ".kt", ".kts", ".swift", ".rs", ".php", ".scala", ".dart", ".groovy", ".gradle", ".m",
             ".mm", ".sol", ".proto", ".json5", ".jsonc", ".vue", ".svelte", ".less", ".scss", ".css", ".zig",
             ".v", ".fs", ".fsx"}
DASH_EXT = {".sql", ".lua", ".hs", ".ada", ".vhd"}
SEMI_EXT = {".ini", ".cfg", ".asm", ".s", ".clj", ".el", ".lisp", ".scm"}
XML_EXT = {".xml", ".html", ".htm", ".xhtml", ".svg", ".vue", ".md", ".markdown", ".jsp", ".aspx", ".csproj",
           ".config", ".plist", ".xaml"}
DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".org", ".textile", ".wiki", ""}
HASH_NAMES = {"dockerfile", "makefile", "gemfile", "rakefile", "procfile", "vagrantfile", "jenkinsfile",
              "brewfile", "podfile", "fastfile", "caddyfile"}


def _suffix(rel: str) -> tuple:
    name = rel.rsplit("/", 1)[-1].lower()
    dot = name.rfind(".")
    ext = name[dot:] if dot > 0 else ""
    if name.startswith(".env") or name.endswith(".env"):
        ext = ".env"
    return name, ext


def _markers(rel: str):
    name, ext = _suffix(rel)
    line_marks, block = [], []
    if ext in HASH_EXT or name in HASH_NAMES or name.startswith(("dockerfile", "makefile")) or ext == ".php":
        line_marks.append("#")
    if ext in SLASH_EXT:
        line_marks.append("//")
        block.append(("/*", "*/"))
    if ext in DASH_EXT:
        line_marks.append("--")
        block.append(("/*", "*/"))
    if ext in SEMI_EXT:
        line_marks.append(";")
    if ext in XML_EXT:
        block.append(("<!--", "-->"))
    doc = ext in DOC_EXT and name not in HASH_NAMES
    return line_marks, block, doc, ext


def _quote_state(line: str, upto: int) -> bool:
    """True when position upto is inside a '...' or "..." string (naive scan, backslash escapes)."""
    q = None
    i = 0
    while i < upto:
        ch = line[i]
        if q:
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                q = None
        elif ch in "\"'`":
            q = ch
        i += 1
    return q is not None


def comment_spans(rel: str, text: str, max_line: int = 2000):
    """Yield (start, end, kind) char ranges of comment / docstring / doc-prose text, one per line.
    kind: 'comment' (code comment) or 'doc' (prose file line or docstring)."""
    line_marks, block, doc, ext = _markers(rel)
    py = ext in (".py", ".pyw")
    pos = 0
    in_block = None         # closing delimiter of an open block comment
    in_doc = None           # closing delimiter of an open python docstring
    for line in text.split("\n"):
        ls, le = pos, pos + len(line)
        pos = le + 1
        if doc:
            if line.strip():
                yield ls, le, "doc"
            continue
        i = 0
        if in_block:
            j = line.find(in_block)
            if j < 0:
                yield ls, le, "comment"
                continue
            yield ls, ls + j, "comment"
            i = j + len(in_block)
            in_block = None
        if in_doc:
            j = line.find(in_doc)
            if j < 0:
                yield ls, le, "doc"
                continue
            yield ls, ls + j, "doc"
            i = j + 3
            in_doc = None
        if py:
            st = line.lstrip()
            for tq in ('"""', "'''"):
                k = line.find(tq, i)
                if k >= 0 and (st.startswith(tq) or st[:4].lower().startswith(("r" + tq, "b" + tq, "u" + tq))
                               or re.match(r"^\s*\w+\s*=\s*[rbuRBU]?$", line[:k])):
                    k2 = line.find(tq, k + 3)
                    if k2 < 0:
                        yield ls + k + 3, le, "doc"
                        in_doc = tq
                        i = le - ls
                    else:
                        yield ls + k + 3, ls + k2, "doc"
                        i = k2 + 3
                    break
            if in_doc:
                continue
        # earliest comment opener outside quotes (one linear scan; very long lines are minified code)
        if len(line) - i > max_line:
            continue
        best = None
        q = None
        k = i
        n_line = len(line)
        while k < n_line:
            ch = line[k]
            if q:
                if ch == "\\":
                    k += 2
                    continue
                if ch == q:
                    q = None
                k += 1
                continue
            if ch in "\"'`":
                q = ch
                k += 1
                continue
            for mk in line_marks:
                if line.startswith(mk, k):
                    prev = line[k - 1] if k > 0 else ""
                    if mk == "#" and prev not in ("", " ", "\t", "(", "[", "{", ",", ";"):
                        continue                # a#b, &#x, url#frag
                    if mk == "//" and prev == ":":
                        continue                # http://
                    if mk == "--" and prev not in ("", " ", "\t"):
                        continue
                    if mk == ";" and line[:k].strip():
                        continue                # only whole-line ; comments
                    best = (k, len(mk), None)
                    break
            if best is None:
                for op, cl in block:
                    if line.startswith(op, k):
                        best = (k, len(op), cl)
                        break
            if best is not None:
                break
            k += 1
        if best is None:
            continue
        k, n, cl = best
        if cl is None:
            yield ls + k + n, le, "comment"
            continue
        j = line.find(cl, k + n)
        if j < 0:
            yield ls + k + n, le, "comment"
            in_block = cl
        else:
            yield ls + k + n, ls + j, "comment"


# ------------------------------------------------------------------ token shape

TRIGGER = re.compile(
    r"(?i)(?<![a-z])(?:pass(?:word|wd|phrase|code)?s?|pwd|pw|login|logon|sign-?in|credentials?|creds?|secrets?|"
    r"tokens?|keys?|api-?keys?|auth\w*|bearer|unlock|codes?|pins?|otp|2fa|mfa|totp|salt|nonce|private|vault|"
    r"rotat\w*|revok\w*|leak\w*|hard-?coded|temp(?:orary)?|todo|fixme|hack|xxx|admin|root|"
    r"basic|session|cookie|signing|hmac|cert\w*)(?![a-z])")
INTRO = re.compile(r"(?i)(?:\b(?:is|was|are|were|still|now|be|use|using|try|with|reads?|says?|equals?|becomes?)"
                   r"|=>|->|→|:=|==|=|:)\s*$")
TOKEN = re.compile(r"[^\s,;\"'`()<>\[\]{}|\u3000-\u303f\uff01-\uff0f\uff1a-\uff1f]+")
STOP = {
    "the", "this", "that", "these", "those", "there", "their", "here", "with", "without", "from", "into", "onto",
    "and", "not", "but", "for", "set", "used", "using", "use", "now", "still", "only", "also", "just", "some",
    "none", "null", "true", "false", "empty", "same", "default", "defaults", "required", "optional", "unused",
    "invalid", "valid", "expired", "missing", "needed", "generated", "configured", "configurable", "stored",
    "hashed", "encrypted", "deprecated", "removed", "disabled", "enabled", "ignored", "supported", "passed",
    "returned", "provided", "different", "correct", "incorrect", "secret", "password", "token", "changeme",
}
CAMEL = re.compile(r"^(?:[a-z]+(?:[A-Z][a-z]+)+|(?:[A-Z][a-z]+){2,}|[A-Z]{2,}(?:_[A-Z0-9]+)*|[a-z]+(?:_[a-z]+)+"
                   r"|[A-Z][a-z]+|[a-z]+(?:-[a-z]+)+)$")
NUMERIC = re.compile(r"^(?:0x[0-9a-fA-F]+|v?\d+(?:[.,:/\-]\d+)*[a-z%]{0,3}|#[0-9a-fA-F]{3,8})$")
ISO_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+\-]\d{2}:?\d{2})?)?$")
IBAN_LIKE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
VOWELS = set("aeiou")
RARE = set("jqxzvkw")
EN_SUFFIX = ("ly", "ed", "ing", "tion", "sion", "ment", "ness", "able", "ible", "ous", "ive", "ize", "ise", "ful",
             "less", "est", "ity", "ance", "ence", "ward", "wards", "wise", "ship", "hood", "ical", "ally")


def shannon(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


def _classes(t: str) -> int:
    return sum((any(c.islower() for c in t), any(c.isupper() for c in t), any(c.isdigit() for c in t),
                any(not c.isalnum() for c in t)))


def _max_consonant_run(t: str, y_vowel: bool = False) -> int:
    best = run = 0
    for c in t.lower():
        if c.isalpha() and c not in VOWELS and not (y_vowel and c == "y"):
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def random_lower(t: str) -> bool:
    """Lowercase letters only: looks generated (long consonant run or several rare letters)."""
    letters = [c for c in t.lower() if c.isalpha()]
    if t.lower().endswith(EN_SUFFIX):
        return False
    rare = sum(1 for c in letters if c in RARE)
    return _max_consonant_run(t) >= 4 or rare >= 2


def sequential(t: str) -> bool:
    """Arithmetic progressions of characters or hex bytes, and short repeated units (test patterns)."""
    if len(t) < 8:
        return False
    d = [ord(b) - ord(a) for a, b in zip(t, t[1:])]
    if sum(1 for x in d if x in (1, -1)) >= 0.7 * len(d):
        return True
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) % 2 == 0:
        bs = [int(t[i:i + 2], 16) for i in range(0, len(t), 2)]
        dd = [b - a for a, b in zip(bs, bs[1:])]
        if dd and Counter(dd).most_common(1)[0][1] >= 0.6 * len(dd):
            return True
    for unit in range(1, 5):
        if len(t) >= 3 * unit and t == (t[:unit] * (len(t) // unit + 1))[:len(t)]:
            return True
    return False


# key names whose value is metadata, not a credential (key_id, token_url, secret_path, ...)
META_SUFFIX = re.compile(r"(?i)(?:id|ids|name|names|path|paths|url|uri|file|files|dir|type|types|version|len|length|"
                         r"size|alg|algorithm|format|at|date|time|ttl|expiry|expires|vector|vectors|example|sample|"
                         r"dummy|fake|placeholder|hash|digest|checksum|fingerprint|header|field|param|env|var|"
                         r"location|endpoint|host|count|policy|mode|scope|scopes)[\"']?\s*$")


def clean_token(tok: str) -> tuple:
    """Strip prose punctuation around a token; returns (offset_into_tok, cleaned)."""
    s, e = 0, len(tok)
    while s < e and tok[s] in "([{<*_~.":
        s += 1
    while e > s and tok[e - 1] in ".,;:!?)]}>*~":
        e -= 1
    return s, tok[s:e]


def not_a_value(t: str) -> bool:
    lo = t.lower()
    if len(t) < 6 or lo in STOP:
        return True
    if "://" in t or t.startswith(("/", "./", "../", "~/", "$", "%", "&", "@", "\\")) or "${" in t:
        return True
    if "@" in t and "." in t.split("@")[-1]:
        return True                     # email
    if NUMERIC.match(t) or ISO_TIME.match(t) or IBAN_LIKE.match(t) or UUID.match(t):
        return True                     # numbers, timestamps, IBANs (PII detectors judge those), UUIDs
    if "\\" in t or t.startswith((":", "-", "+")) or "::" in t:
        return True                     # escapes, symbols, code references, command-line flags
    if t.endswith(("=", ":")) and (identifier_like(t.rstrip("=:")) or re.fullmatch(r"[a-z]+", t.rstrip("=:"))):
        return True                     # key= with the value elsewhere
    if t.isalpha() and not t.isascii() and (t.islower() or t.istitle() or t.isupper()):
        return True                     # a word in another script (a password there carries digits/symbols)
    if re.fullmatch(r"[A-Z]{1,5}-?\d{1,6}(?:-[A-Z0-9]{1,6})?", t):
        return True                     # algorithm / standard names: RSA-2048, RFC4880, SHA-256, ED25519-1
    parts = [p for p in re.split(r"[/:.=#,@?]+", t) if p]
    word_plus_year = len(parts) == 2 and any(p.isdigit() and len(p) >= 4 for p in parts)   # Word@1998
    if len(parts) >= 2 and not word_plus_year and all(identifier_like(p, relaxed=True) or NUMERIC.match(p) for p in parts):
        return True                     # word paths / qualified names: secret/data/app/prod, sts:Action, a=b
    if sequential(t):
        return True                     # counters and repeated patterns: 000102..., abcdef..., 0b0b0b...
    if re.match(r"^[\w\-]+(?:\.[\w\-]+)+$", t) and not re.search(r"\d", t.split(".")[-1]) \
            and t.split(".")[-1].isalpha() and len(t.split(".")[-1]) <= 6 and not re.search(r"[A-Z].*[a-z].*\d", t):
        return True                     # dotted name / file name / host: not the comment value we look for
    if re.match(r"^[A-Za-z_][\w]*\(.*", t) or t.endswith("()"):
        return True                     # call
    if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)*", t):
        return False                    # lowercase word(s): judged by random_lower in the scorer
    if CAMEL.match(t) or identifier_like(t):
        return True
    return False


INTRO_WORDS = {"is", "was", "are", "were", "still", "now", "be", "use", "using", "try", "with", "read", "reads",
               "say", "says", "equals", "become", "becomes", "to"}
# scheme words and command-line flags that are directly followed by the credential (Bearer <t>, -p <pw>)
INTRO_FLAGS = {"bearer", "basic", "token", "-p", "--password", "--pass", "--passwd", "--token", "--secret",
               "--api-key", "--apikey", "--key", "--auth", "--auth-token", "--access-token", "--client-secret"}
INTRO_SYMS = ("=>", "->", "\u2192", ":=", "==", "=", ":")


def _introduced(body: str, ts: int) -> bool:
    """The token at ts directly follows an introducer word or symbol."""
    prev = body[max(0, ts - 24):ts].rstrip().rstrip("\"'`").rstrip()
    if not prev:
        return False
    if prev.endswith(INTRO_SYMS):
        return True
    m = re.search(r"(-{0,2}[A-Za-z][\w\-]*)$", prev)
    if not m:
        return False
    w = m.group(1).lower()
    return w in INTRO_WORDS or w in INTRO_FLAGS


def _wordy(piece: str, relaxed: bool = False) -> bool:
    if len(piece) <= 1:
        return True
    if piece.isdigit():
        return len(piece) <= 3                       # x509, sha256; 4+ digit runs look like password suffixes
    if piece.isupper() and len(piece) <= 5:
        return True                                  # acronym
    lo = piece.lower()
    if relaxed and len(lo) <= 4:
        return True                                  # abbreviations in long qualified names: sts, crl, http
    return any(c in VOWELS for c in lo) and _max_consonant_run(lo.rstrip("y")) <= (4 if relaxed else 3)


_CAMEL_SPLIT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def identifier_like(t: str, relaxed: bool = False) -> bool:
    """snake / camel / dotted / kebab identifier made of word-like pieces (function names, constants).
    Names with 3+ separated chunks (or relaxed=True) accept short abbreviations without vowels."""
    if not re.fullmatch(r"[A-Za-z_][\w\-.]*", t):
        return False
    chunks = [c for c in re.split(r"[_\-.]+", t) if c]
    relaxed = relaxed or len(chunks) >= 3
    pieces = [p for chunk in chunks for p in _CAMEL_SPLIT.findall(chunk)]
    if not pieces:
        return True
    if len(pieces) >= 3 and (sum(len(p) for p in pieces) < 3 * len(pieces) or sum(1 for p in pieces if len(p) == 1) > 2):
        return False                                 # random strings split into many tiny pieces
    return all(_wordy(p, relaxed) for p in pieces)


def comment_value_score(t: str, strict: bool) -> float:
    """0 when t does not look like a credential value. strict: t directly follows an introducer."""
    if not_a_value(t):
        return 0.0
    cl = _classes(t)
    h = shannon(t)
    if strict:
        if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)*", t):
            letters = t.replace("_", "").replace("-", "")
            if len(letters) >= 8 and all(random_lower(p) or len(p) <= 4 for p in re.split(r"[_\-]", t)) \
                    and random_lower(letters):
                return 0.9
            return 0.0
        if cl >= 2 and len(t) >= 6:
            return 1.0
        return 0.0
    # loose: anywhere in a credential-talking comment, must be clearly random
    if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)*", t):
        return 0.0
    if len(t) >= 16 and cl >= 3 and h >= 3.5:
        return 0.9
    if len(t) >= 20 and cl >= 2 and h >= 3.8 and not t.isalpha():
        return 0.8
    if len(t) >= 32 and re.fullmatch(r"[0-9a-f]+", t) and h >= 3.2:
        return 0.7
    return 0.0


@register("d12_comment_secrets")
def d12_comment_secrets(ctx, cands, params):
    """params: score_strict (0.75), score_loose (0.65), docs (true: also prose files and docstrings),
    window (6: max words between the trigger word and the value), kind ("password")."""
    s_strict = float(params.get("score_strict", 0.75))
    s_loose = float(params.get("score_loose", 0.65))
    use_docs = bool(params.get("docs", True))
    loose_docs = bool(params.get("loose_docs", False))
    window = int(params.get("window", 6))
    doc_max_line = int(params.get("doc_max_line", 400))
    kind = params.get("kind", "password")
    for rel, text in ctx.files.items():
        for cs, ce, ckind in comment_spans(rel, text):
            if ckind == "doc" and not use_docs:
                continue
            body = text[cs:ce]
            if len(body) < 8:
                continue
            if ckind == "doc" and (len(body) > doc_max_line or body.lstrip()[:1] in ("{", "[")):
                continue                        # data dumps (JSON lines) in prose files
            trig = [m.end() for m in TRIGGER.finditer(body)]
            if not trig:
                continue
            for m in TOKEN.finditer(body):
                off, tok = clean_token(m.group(0))
                if not tok:
                    continue
                ts = m.start() + off
                strict = False
                if _introduced(body, ts):
                    prior = [p for p in trig if p <= ts]
                    if prior and len(body[prior[-1]:ts].split()) <= window:
                        strict = True
                        raw = body[max(0, ts - 60):ts].rstrip().rstrip("\"'`").rstrip()
                        lead = re.sub(r"\s*(?:=>|->|:=|==|=|:)$", "", raw)
                        if lead != raw and META_SUFFIX.search(lead):
                            continue            # key_id = ..., token_url: ..., secret_path = ...
                if not strict and ckind == "doc" and not loose_docs:
                    continue
                sc = comment_value_score(tok, strict)
                if sc <= 0:
                    continue
                score = s_strict if strict else s_loose
                cands.append(ctx.candidate(rel, cs + ts, cs + ts + len(tok), kind=kind, score=score,
                                           source="d12_comment_secrets",
                                           features={"comment": ckind, "strict": strict}))
    return cands


# ------------------------------------------------------------------ credential clusters

IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])")
HOSTNAME = re.compile(r"(?<![\w.\-@])(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9\-]{1,23}"
                      r"(?![\w\-]|\.[A-Za-z0-9])")
URL_HOST = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://(?:[^\s/@\"'<>]*@)?(\[[0-9a-fA-F:.]+\]|[^\s/:?#\"'<>@,;)]+)")
# well-known public / documentation hosts (generic suffix list, not data values)
PUBLIC_SUFFIX = (
    "example.com", "example.org", "example.net", "example", "test", "invalid", "localhost", "github.com",
    "githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com", "googleapis.com", "gstatic.com",
    "microsoft.com", "microsoftonline.com", "windows.net", "azure.com", "apple.com", "amazon.com",
    "slack.com", "stripe.com", "twilio.com", "sendgrid.net", "mailgun.org", "paypal.com", "facebook.com",
    "twitter.com", "x.com", "linkedin.com", "npmjs.org", "npmjs.com", "pypi.org", "python.org", "docker.io",
    "docker.com", "quay.io", "gcr.io", "maven.org", "apache.org", "debian.org", "ubuntu.com", "fedoraproject.org",
    "w3.org", "schema.org", "mozilla.org", "cloudflare.com", "openai.com", "anthropic.com", "heroku.com",
    "herokuapp.com", "readthedocs.io", "readthedocs.org", "wikipedia.org", "stackoverflow.com", "sentry.io",
    "datadoghq.com", "atlassian.net", "atlassian.com", "jetbrains.com", "letsencrypt.org", "digicert.com",
    "ietf.org", "freedesktop.org", "opensuse.org", "golang.org", "rust-lang.org", "nodejs.org", "kernel.org",
)
PUBLIC_PREFIX = {"www", "docs", "doc", "status", "help", "support", "blog", "cdn", "static", "assets", "public",
                 "community", "forum", "news", "jobs", "careers", "about", "developer", "developers", "mirror",
                 "mirrors", "download", "downloads"}
PUBLIC_TLD2 = {"com", "net", "org", "io", "co", "dev", "app", "ai", "me", "info", "biz", "us", "eu"}
PUBLIC_AWS = ("sts.amazonaws.com", "s3.amazonaws.com", "iam.amazonaws.com")
PUBLIC_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "0.0.0.0", "255.255.255.255",
              "127.0.0.1", "208.67.222.222", "208.67.220.220"}
FILE_TLDS = {"py", "js", "ts", "json", "yml", "yaml", "xml", "html", "htm", "txt", "md", "sh", "conf", "cfg", "ini",
             "toml", "log", "pem", "key", "crt", "csv", "jar", "war", "zip", "gz", "tgz", "tar", "png", "jpg", "gif",
             "svg", "css", "java", "go", "rb", "php", "c", "h", "cpp", "rs", "lock", "env", "sql", "db", "so", "dll",
             "exe", "bin", "class", "properties", "gradle", "kt", "swift", "pdf", "doc", "lua", "pl", "tf", "j2",
             "tpl", "tmpl", "bak", "old", "orig", "service", "socket", "timer", "d", "local_settings", "settings",
             "get", "set", "post", "put", "id", "name", "value", "type", "length", "format", "map", "keys", "items",
             "join", "split", "replace", "strip", "lower", "upper", "append", "push", "then", "catch", "default",
             "config", "client", "server", "connect", "query", "execute", "data", "result", "response", "request",
             "headers", "body", "text", "json", "user", "username", "password", "host", "port", "path", "url",
             "environ", "env", "args", "kwargs", "self", "this", "prototype", "exports", "module", "log", "info",
             "debug", "warn", "error"}


def host_ok(h: str) -> bool:
    """A host / IP that may be an internal partner (not loopback, not documentation, not a public service)."""
    h = h.strip("[]").rstrip(".").lower()
    if not h or len(h) < 4:
        return False
    if IPV4.fullmatch(h):
        if h in PUBLIC_IPS or h.startswith(("127.", "0.", "255.", "224.", "169.254.")):
            return False
        if h.startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
            return False                         # documentation ranges
        parts = [int(p) for p in h.split(".")]
        return parts[0] != 0 and not all(p == 0 for p in parts[1:])
    if "." not in h or h.endswith(".local.host"):
        return False
    if h.split(".", 1)[0] in PUBLIC_PREFIX:
        return False                             # public-facing web / docs / status sites
    tld = h.rsplit(".", 1)[-1]
    if h.count(".") == 1 and tld in PUBLIC_TLD2:
        return False                             # bare registrable domain of a public service (vendor.com)
    if tld in FILE_TLDS or tld.isdigit():
        return False
    for suf in PUBLIC_SUFFIX:
        if h == suf or h.endswith("." + suf):
            return False
    if h in PUBLIC_AWS:
        return False
    if re.fullmatch(r"[a-z_]+\.[a-z_]+", h) and tld not in ("com", "net", "org", "io", "de", "internal", "lan",
                                                             "local", "corp", "intra", "priv", "cloud", "systems"):
        return False                             # obj.attr
    return True


HOST_KEY = re.compile(r"(?i)(?:^|[_\-.\s\"'])(?:host(?:name)?|server|endpoint|address|addr|ip|domain|"
                      r"db_?host|dsn|url|uri|broker|bastion|jump|proxy|gateway)s?[\"']?\s*(?::=|=>|[:=])\s*")
CRED_KEY = re.compile(r"(?i)(?:password|passwd|pwd|pass|secret|token|api[_\-]?key|apikey|auth|credential|"
                      r"private[_\-]?key|access[_\-]?key)")
CALL = re.compile(r"(?<![\w.])[A-Za-z_][\w.]{0,80}\s*\(([^()\n]{0,400})\)")
STR_ARG = re.compile(r"(?:(\w+)\s*=\s*)?([\"'])((?:\\.|(?!\2).){1,200})\2")
PORT_ARG = re.compile(r"(?<![\w.\"'])(\d{2,5})(?![\w.\"'])")


def _hosts_in(text: str, s: int, e: int):
    """(start, end) of host names and IPv4 addresses inside text[s:e]."""
    seg = text[s:e]
    out = []
    for m in IPV4.finditer(seg):
        out.append((s + m.start(), s + m.end()))
    for m in HOSTNAME.finditer(seg):
        a, b = s + m.start(), s + m.end()
        if any(x <= a < y for x, y in out):
            continue
        out.append((a, b))
    return out


def _calls_short_lines(text: str, max_line: int = 2000):
    """CALL matches on lines shorter than max_line (minified / data lines are skipped), absolute offsets."""
    pos = 0
    for line in text.split("\n"):
        if "(" in line and "," in line and len(line) <= max_line:
            for m in CALL.finditer(text, pos, pos + len(line)):
                yield m
        pos += len(line) + 1


@register("d12_cluster_partners")
def d12_cluster_partners(ctx, cands, params):
    """params: score (0.7), url (true), call (true), block (true), block_lines (6),
    positional_password (true), pw_score (0.7), group (false: partners masked independently)."""
    score = float(params.get("score", 0.7))
    thr = float(ctx.config.get("threshold", 0.5))
    block_lines = int(params.get("block_lines", 6))
    do_url, do_call, do_block = (bool(params.get(k, True)) for k in ("url", "call", "block"))
    do_pos = bool(params.get("positional_password", True))
    pw_score = float(params.get("pw_score", 0.7))
    max_line = int(params.get("max_line", 2000))
    have = {(c.file, c.start, c.end) for c in cands}
    by_file: dict = {}
    for c in cands:
        if is_selected(c, thr) and c.kind not in ("internal_host", "internal_ip", "email", "person_name"):
            by_file.setdefault(c.file, []).append(c)
    new = []

    def add(rel, a, b, src, kind=None, sc=None):
        text = ctx.files[rel]
        v = text[a:b]
        if kind is None:
            if not host_ok(v):
                return
            kind = "internal_ip" if IPV4.fullmatch(v) else "internal_host"
        if (rel, a, b) in have:
            return
        have.add((rel, a, b))
        new.append(ctx.candidate(rel, a, b, kind=kind, score=score if sc is None else sc,
                                 source="d12_cluster_partners", features={"cluster": src}))

    for rel, text in ctx.files.items():
        creds = by_file.get(rel, [])
        lines_done = set()
        for c in creds:
            ls, le = ctx.line_bounds(rel, c.start)
            if le - ls > max_line:
                continue                    # minified code / data dumps: no clusters (and no quadratic scans)
            line = text[ls:le]
            # 1. URL cluster: host of the URL that carries the credential
            if do_url and "://" in line:
                for m in URL_HOST.finditer(line):
                    url_end = m.end()
                    nxt = re.search(r"[\s\"'<>`]", line[url_end:])
                    url_stop = url_end + (nxt.start() if nxt else len(line) - url_end)
                    if ls + m.start() <= c.start and c.end <= ls + url_stop:
                        add(rel, ls + m.start(1), ls + m.end(1), "url")
            # 2. call cluster: host-like string args of the call that carries the credential
            if do_call and "(" in line:
                for m in CALL.finditer(line):
                    if not (ls + m.start(1) <= c.start and c.end <= ls + m.end(1)):
                        continue
                    for a in STR_ARG.finditer(m.group(1)):
                        a0 = ls + m.start(1) + a.start(3)
                        a1 = a0 + len(a.group(3))
                        if IPV4.fullmatch(a.group(3)) or HOSTNAME.fullmatch(a.group(3)):
                            add(rel, a0, a1, "call")
            # 3. block cluster: HOST / SERVER / ... keys within a few lines of the credential
            if do_block:
                key = (ls,)
                if key in lines_done:
                    continue
                lines_done.add(key)
                lo = ctx.line_no(rel, c.start)
                nl = ctx._newlines(rel)
                first, last = max(1, lo - block_lines), lo + block_lines
                for ln in range(first, last + 1):
                    if ln - 1 > len(nl):
                        break
                    s = nl[ln - 2] + 1 if ln >= 2 else 0
                    e = nl[ln - 1] if ln - 1 < len(nl) else len(text)
                    if s >= e or e - s > max_line:
                        continue
                    seg = text[s:e]
                    for hk in HOST_KEY.finditer(seg):
                        for a, b in _hosts_in(text, s + hk.end(), min(e, s + hk.end() + 200)):
                            add(rel, a, b, "block")
                            break
        # 4. positional connect(host, port, user, password): the password of a host+port call
        if do_pos and "(" in text:
            for m in _calls_short_lines(text):
                args = m.group(1)
                if args.count(",") < 3:
                    continue
                parts = [p.strip() for p in args.split(",")]
                for i in range(len(parts) - 3):
                    h, p, u, pw = parts[i:i + 4]
                    if not (re.fullmatch(r"[\"'][^\"']+[\"']", h) and re.fullmatch(r"\d{2,5}", p)
                            and re.fullmatch(r"[\"'][^\"']*[\"']", u) and re.fullmatch(r"[\"'][^\"']{4,}[\"']", pw)):
                        continue
                    hv = h[1:-1]
                    if not (IPV4.fullmatch(hv) or HOSTNAME.fullmatch(hv)) or not host_ok(hv):
                        continue
                    base = m.start(1)
                    off = 0
                    spans = []
                    for part in args.split(","):
                        lead = len(part) - len(part.lstrip())
                        spans.append((base + off + lead, base + off + lead + len(part.strip())))
                        off += len(part) + 1
                    hs, he = spans[i]
                    add(rel, hs + 1, he - 1, "positional")
                    ps, pe = spans[i + 3]
                    add(rel, ps + 1, pe - 1, "positional", kind="password", sc=pw_score)
    cands.extend(new)
    return cands


# ------------------------------------------------------------------ strict propagation

_WORDS = re.compile(r"\w+")
_WORD = re.compile(r"\w")


@register("d12_propagate_strict")
def d12_propagate_strict(ctx, cands, params):
    """Value propagation for strong values only: len >= min_len (10), at least two character classes or a long
    hex/base64 run, entropy >= min_entropy (3.0), not an identifier / dotted name. Each new occurrence is
    grouped with its seed. params: min_len, min_entropy, hosts (true: also internal hosts / IPs)."""
    min_len = int(params.get("min_len", 10))
    min_h = float(params.get("min_entropy", 3.0))
    hosts = bool(params.get("hosts", True))
    thr = float(params.get("threshold", ctx.config.get("threshold", 0.5)))
    seeds = {}
    for c in cands:
        v = c.value
        if v in seeds or "\n" in v or v.strip() != v or not is_selected(c, thr):
            continue
        if c.kind in ("internal_host", "internal_ip"):
            if hosts and host_ok(v) and len(v) >= 7:
                seeds[v] = c
            continue
        if len(v) < min_len or shannon(v) < min_h or _classes(v) < 2 or CAMEL.match(v) or not_a_value(v):
            continue
        seeds[v] = c
    if not seeds:
        return cands
    anchors: dict = {}
    for v in seeds:
        best = max(_WORDS.finditer(v), key=lambda m: m.end() - m.start(), default=None)
        if best is None or best.end() - best.start() < 3:
            continue
        anchors.setdefault(best.group(0), []).append((v, best.start()))
    have = {(c.file, c.start, c.end) for c in cands}
    for rel, text in ctx.files.items():
        n = len(text)
        for m in _WORDS.finditer(text):
            hits = anchors.get(m.group(0))
            if not hits:
                continue
            for v, off in hits:
                s = m.start() - off
                e = s + len(v)
                if s < 0 or e > n or (rel, s, e) in have or not text.startswith(v, s):
                    continue
                if (s > 0 and _WORD.match(v[0]) and _WORD.match(text[s - 1])) or \
                        (e < n and _WORD.match(v[-1]) and _WORD.match(text[e])):
                    continue
                src = seeds[v]
                if not src.group:
                    src.group = "val:" + hashlib.sha1(v.encode("utf-8", "surrogateescape")).hexdigest()[:16]
                c = ctx.candidate(rel, s, e, kind=src.kind, score=src.score, source="d12_propagate_strict",
                                  group=src.group, decision=src.decision)
                cands.append(c)
                have.add((rel, s, e))
    return cands
