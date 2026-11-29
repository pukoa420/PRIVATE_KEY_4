"""G-01: "general mode" rules, for data that is not labelled like the JetBrains dev bench.

R2-BEST-v2 follows the dev bench's convention: password hashes, weak passwords and most names / emails in code
are decoys there, so v2 keeps them. Other secret and PII datasets count them as leaks. These five generators
cover those classes; they emit decision "mask" and are meant to run at the END of the v2 pipeline (after its
filters), as in configs/R2-GENERAL.json. The submission default does not use them.

  g01_crypt_hash   password hashes in crypt / LDAP / framework formats: $1$ $5$ $6$ $apr1$ $y$ $2a/b/y$ bcrypt,
                   $argon2, pbkdf2_sha256$..., {SSHA}..., MySQL *<40 hex> (shadow, htpasswd, SQL dumps, configs)
  g01_cred_assign  the value under a credential key, weak ones included: PHP define('AUTH_KEY', '...'),
                   $db_pass = '...', KEY=value, "password": "...", <password>..</password>, key="Password"
                   value="..", --password=...; long values with spaces / punctuation (WordPress salts) too.
                   Placeholders, templates, references and UI text are skipped.
  g01_key_files    key files known by name (master.key, *.key, *.secret, secret_key_base) whose body is only
                   hex / base64 tokens
  g01_pii_general  emails and phone numbers everywhere (minus role mailboxes, reserved example domains and
                   dummy numbers); person names after simple cues (Name:, Dear .., Mr/Mrs .., sign-offs, name
                   keys, XML name tags); street addresses (house number + street word in EN/DE/FR/ES/IT/NL/PT,
                   or an Address: cue)

Hand-written regexes and word lists only (standard library); no values from any labels.
"""
from __future__ import annotations

import re

from gateway.components import d10_pii as d10
from gateway.components.d14_name_filters import is_symbolic, is_ui_text
from gateway.registry import register

SCORE = 0.95
CODE_EXT = {".py", ".pyi", ".pyx", ".mjs", ".cjs", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".kts", ".scala", ".go", ".rb", ".cs", ".c", ".h",
            ".cc", ".cpp", ".hpp", ".rs", ".swift", ".m", ".mm", ".php", ".pl", ".lua", ".dart", ".groovy", ".r",
            ".jl", ".ex", ".exs", ".erl", ".hs", ".clj", ".vue", ".svelte"}


def _ext(rel: str) -> str:
    base = rel.rsplit("/", 1)[-1]
    return "." + base.rsplit(".", 1)[-1].lower() if "." in base.lstrip(".") else ""


def _emit(ctx, out, seen, rel, s, e, kind, source):
    text = ctx.files[rel]
    while s < e and text[s] in " \t\r":
        s += 1
    while e > s and text[e - 1] in " \t\r":
        e -= 1
    if e - s < 3 or "\n" in text[s:e] or (rel, s, e) in seen:
        return
    seen.add((rel, s, e))
    out.append(ctx.candidate(rel, s, e, kind=kind, score=SCORE, source=source, decision="mask"))


# ============================================================================================ 1. crypt hashes

B64C = r"[./A-Za-z0-9]"
CRYPT_RE = re.compile(
    r"(?<![\w$./*])("
    rf"\$2[abxy]?\$\d{{2}}\${B64C}{{53}}"                                         # bcrypt
    rf"|\$(?:1|5|6|apr1|md5|sha1|y|gy|7)\$(?:rounds=\d{{1,7}}\$)?(?:{B64C}{{1,64}}\$){{1,2}}{B64C}{{8,}}"  # md5/sha/yes-crypt
    r"|\$argon2(?:id|i|d)\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]{8,}\$[A-Za-z0-9+/]{16,}"  # argon2
    r"|\$scrypt\$[^\s$'\"]{1,40}\$[A-Za-z0-9+/.]{8,}\$[A-Za-z0-9+/.]{16,}"
    r"|(?:pbkdf2_sha(?:1|256|512)|bcrypt_sha256|argon2)\$[^\s$'\"]{1,60}\$[A-Za-z0-9./+=]{4,}\$[A-Za-z0-9./+=]{16,}"  # Django
    r"|\{(?:SSHA|SSHA256|SSHA512|SHA|SHA256|SHA512|SMD5|MD5|CRYPT|PBKDF2(?:-SHA\d+)?)\}[A-Za-z0-9+/=$.]{12,}"  # LDAP
    r"|\*[0-9A-F]{40}|\*[0-9a-f]{40}"                                                 # MySQL native
    r")(?![\w./$+=])")


def crypt_hash_ok(v: str) -> bool:
    body = v.rsplit("$", 1)[-1] if "$" in v else v.split("}", 1)[-1].lstrip("*")
    return len(set(body)) >= 6 and not re.fullmatch(r"(.)\1+|[x.]+|X+", body)


@register("g01_crypt_hash")
def g01_crypt_hash(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        if "$" not in text and "{" not in text and "*" not in text:
            continue
        for m in CRYPT_RE.finditer(text):
            if crypt_hash_ok(m.group(1)):
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "password", "g01_crypt_hash")
    return cands + out


# ============================================================================================ 2. credential assignments

CRED_PARTS = {"password", "passwd", "pass", "pwd", "psw", "passphrase", "passwort", "passwortes", "kennwort",
              "contrasena", "contraseña", "senha", "motdepasse", "wachtwoord", "secret", "secrets", "token",
              "apikey", "salt", "nonce", "credential", "credentials", "privatekey", "secretkey", "accesskey"}
KEY_LEAD = {"api", "auth", "access", "private", "secret", "master", "encryption", "encrypt", "signing", "sign",
            "session", "app", "client", "secure", "logged", "nonce", "hmac", "jwt", "license", "licence", "aes",
            "crypt", "cipher", "consumer", "shared", "rails", "django", "flask", "laravel", "wp", "db", "admin"}
NEG_PARTS = {"url", "uri", "endpoint", "path", "file", "filename", "dir", "name", "type", "length", "len", "field",
             "label", "prompt", "header", "param", "params", "env", "id", "ids", "policy", "expiry", "expires",
             "expiration", "ttl", "timeout", "count", "format", "regex", "pattern", "min", "max", "size", "enabled",
             "enable", "required", "mode", "store", "location", "method", "algorithm", "algo", "version",
             "prefix", "suffix", "title", "placeholder", "hint", "message", "msg", "text", "error", "errors",
             "reset", "strength", "rules", "rule", "validation", "validator", "policy", "change", "changed",
             "forgot", "manager", "provider", "class", "service", "handler", "input", "form", "button", "icon",
             "visible", "show", "hide", "toggle", "column", "table", "lifetime", "duration", "age", "limit",
             "storage", "source", "kind", "usage", "description", "desc", "help", "doc", "docs", "link", "page",
             "route", "view", "template", "ref", "arn", "var", "variable", "secretname", "selector", "at", "date",
             "time", "timestamp", "created", "updated", "rotated", "vector", "example", "sample", "startswith",
             "endswith", "contains", "icontains", "exact", "iexact", "isnull", "in", "gt", "lt", "like"}
AUTH_LEAD = {"basic", "http", "proxy", "npm", "registry", "smtp", "db", "neo4j"}
NONCRED_PARTS = {"public", "page", "next", "continuation", "pagination", "cursor", "sync", "csrf", "xsrf", "test"}
TRAIL_OK = {"word", "phrase", "key", "value", "hash", "hashed", "plain", "plaintext", "text", "str", "string", "enc",
            "encrypted", "b64", "base64", "raw", "secret", "token", "salt", "code", "pin", "1", "2", "data", "base"}
FLAG_LEAD = {"is", "has", "use", "enable", "show", "require", "min", "max", "allow", "needs", "need", "should",
             "can", "get", "set", "check", "validate", "verify", "on", "handle", "no"}
PW_PARTS = {"password", "passwd", "pass", "pwd", "psw", "passphrase", "passwort", "kennwort", "contrasena",
            "contraseña", "senha", "motdepasse", "wachtwoord"}


def name_parts(name: str) -> list:
    n = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name.strip("\"'$@:-"))
    return [p for p in re.split(r"[^A-Za-z0-9ñ]+", n.lower()) if p]


def cred_name(name: str) -> str:
    """'' if the key name is not a credential name, else 'password' or 'secret'."""
    parts = name_parts(name)
    if not parts or len(parts) > 7 or parts[0] in FLAG_LEAD or parts[-1] in NEG_PARTS or NONCRED_PARTS & set(parts):
        return ""
    joined = "".join(parts)
    if joined in ("secretkeybase", "masterkey", "appkey", "authkey", "securekey"):
        return "secret"
    hit = ""
    for i, p in enumerate(parts):
        if i < len(parts) - 2 or (i == len(parts) - 2 and parts[-1] not in TRAIL_OK):
            continue                                   # the credential word must end the name (db_password_hash)
        if p in PW_PARTS:
            hit = hit or "password"
        elif p in CRED_PARTS:
            hit = "secret" if hit != "password" else hit
        elif p == "key" and i > 0 and parts[i - 1] in KEY_LEAD:
            hit = hit or "secret"
        elif p == "auth" and i == len(parts) - 1 and (len(parts) == 1 or parts[-2] in AUTH_LEAD):
            hit = hit or "secret"
    return hit


PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:x+|\*+|\.+|-+|_+|#+|\?+|0+|1234|12345|123456|null|nil|none|undefined|true|false|yes|no|on|off|"
    r"empty|blank|n/?a|tbd|todo|fixme|required|optional|string|str|text|value|values|secret|secrets|password|"
    r"passwd|pass|pwd|token|key|apikey|api[_-]?key|changeme|change[_-]?me|change[_-]?it|change[_-]?this|"
    r"replace[_-]?me|redacted|hidden|removed|masked|omitted|placeholder|default|example|sample|dummy|test|"
    r"demo|secret[_-]?key|access[_-]?key|private[_-]?key|your[\w .-]*|"
    r"(?:my|the|some|enter|insert|put|add|set)[ _.-][\w .-]*|my_?(?:password|secret|token|key|pass|pwd|api_?key)\w*|"
    r".*[ _-]here|.*goes[_ ]here|<[^>]*>|\[[^\]]*\]|\{[^}]*\}|\(.*\)|%[\w.]+%|%s|%d|\?|fail|ok|success|error)$")
PLACEHOLDER_IN_RE = re.compile(r"\[[a-z _-]+\]|<[a-z _-]+>|\{[a-z _-]+\}|\.\.\.|…|0123456789|123456789|\*$|:$")
TEMPLATE_RE = re.compile(r"\$\{|\{\{|\{%|%\(|#\{|<%|\$\(|^\$[A-Za-z_][\w.]*$|\$[A-Z_][A-Z0-9_]{2,}(?![a-z])|^@\w+@$|^%\w+%$|"
                         r"^(?i:env|vault|secret|ssm|aws|gcp|azure|op|keyring|file|ref)\s*[:(\[]|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
UNQUOTED_REF_RE = re.compile(r"^[A-Za-z_][\w]*(?:(?:\.|::|->)[A-Za-z_]\w*)*(?:\(.*\)?|\[.*\]?)?;?$")
UI_WORDS_RE = re.compile(r"(?i)\b(?:please|enter|your|must|should|invalid|incorrect|wrong|the|is|are|not|to|for|of|and)\b")
FILE_VALUE_RE = re.compile(r"(?i)^(?:[~.]{0,2}/|[a-z]:\\)|\.(?:pem|key|crt|cer|p12|pfx|jks|json|txt|yml|yaml|"
                           r"env|ini|conf|cfg|properties|xml|gpg|asc|der|keystore|sh|py|bat|ps1|cmd|js|rb|exe|"
                           r"jar|so|dll|bin)$")
CODEISH_RE = re.compile(r"^[).,;+\]}]|\)\.\w|\.\w+\(|\w\(\)|\s\|\s|^(?:process\.env|os\.environ|System\.getenv|ENV\[)|</?\w+[^<>]*>")
DATE_RE = re.compile(r"^\d{4}-\d\d-\d\d(?:[T ][\d:.]+Z?)?$|^\d\d?[./]\d\d?[./]\d{2,4}$")
PW_WORDY_RE = re.compile(r"(?i)^[a-z_:. -]*(?:pass|secret|pwd|salt|token|key)[a-z_:. -]*$")


def value_ok(v: str, kind: str, rel: str, quoted: bool) -> bool:
    v = v.strip()
    if not (3 <= len(v) <= 300) or "\n" in v:
        return False
    if PLACEHOLDER_RE.match(v) or PLACEHOLDER_IN_RE.search(v) or TEMPLATE_RE.search(v) or FILE_VALUE_RE.search(v):
        return False
    if not re.search(r"[\x21-\x7e]", v) or d10.EMAIL_RE.fullmatch(v):
        return False                                   # no ASCII at all (translated label) / an email address
    if v[0] in "!|>&*" or v.startswith(("http://", "https://")) and "@" not in v:
        return False
    if len(set(v)) <= 2:
        return False
    if is_ui_text(v, rel) or is_symbolic(v) or CODEISH_RE.search(v) or DATE_RE.match(v):
        return False
    if re.fullmatch(r"(?:\\x[0-9A-Fa-f]{2})+", v):
        return False                                   # an escaped byte string (OID, test vector)
    if PW_WORDY_RE.match(v):
        return False                                   # x-pack-test-password, somepassword, pass:password
    words = v.split()
    if len(words) >= 3 and sum(c.isalpha() or c in " .,'!?:" for c in v) >= 0.92 * len(v) and (
            v[0].isupper() or UI_WORDS_RE.search(v)):
        return False                                   # a sentence / UI text, not a credential (passphrases stay)
    if not quoted and (_ext(rel) in CODE_EXT and UNQUOTED_REF_RE.match(v) or "(" in v or
                       re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+,?", v)):
        return False                                   # a variable, attribute or call
    if len(words) >= 5 and sum(c.isalpha() or c == " " for c in v) >= 0.8 * len(v):
        return False                                   # prose
    if kind == "secret":
        if len(v) < 8 or re.fullmatch(r"[^\W\d_]+(?:[_.-][^\W\d_]+)*", v) or re.fullmatch(r"[A-Za-z ]+", v):
            return False                               # a word, identifier or phrase, not key material
        if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){2,}", v) or (v.isdigit() and len(v) < 16) or re.search(r"\w\([^)]*\)", v):
            return False                               # dotted name, short number, code
    return True


Q = r"(?:\\.|[^\\\n])"
PHP_DEFINE_RE = re.compile(r"\bdefine\(\s*(['\"])([\w.-]{2,80})\1\s*,\s*(['\"])((?:\\.|(?!\3)[^\\\n]){0,300})\3")
QUOTED_RE = re.compile(
    r"(?<![\w$-])(\$?[A-Za-z_][\w.-]{1,80}|\"[\w .-]{2,80}\"|'[\w .-]{2,80}')\]?\s*"
    r"(?::=|=>|==|=|:)\s*([\"'`])((?:\\.|(?!\2)[^\\\n]){0,300})\2")
PAIR_RE = re.compile(r"[(\[{]\s*([\"'])([\w .-]{2,80})\1\s*,\s*([\"'])((?:\\.|(?!\3)[^\\\n]){0,300})\3\s*[)\]}]")
UNQUOTED_RE = re.compile(
    r"(?:^|(?<=[\s;,?&{(]))(?:export[ \t]+)?([A-Za-z_][\w.-]{1,80})[ \t]*(?:=|:)[ \t]*"
    r"([^\s'\"`#;,&)}<>\[(][^\s;,&)}<>\"'`]{0,299})", re.M)
XML_ELEM_RE = re.compile(r"<((?:[\w-]+:)?[A-Za-z_][\w.-]{1,60})(?:\s[^<>\n]*)?>([^<>\n]{1,300})</\1>")
XML_KV_RE = re.compile(r"\b(?:key|name)\s*=\s*\"([\w .:-]{2,80})\"\s+value\s*=\s*\"([^\"\n]{1,300})\"")
FLAG_RE = re.compile(r"(?<![\w-])--?([A-Za-z][\w-]{1,40})(?:=|[ \t]+)(['\"]?)([^\s'\"()]{3,200})\2(?=\s|$)")


CRED_HINTS = ("pass", "pwd", "psw", "secret", "token", "key", "salt", "nonce", "credential",
              "kennwort", "contrase", "senha", "motdepasse", "wachtwoord")


def iter_assignments(ctx, rel: str):
    """(key name, value start, value end, quoted) for every key/value shape in the file (PHP define(), quoted
    and bare assignments, pairs, XML elements, key=/value= attributes, --flags). Shared by g01_cred_assign
    and the Paranoid level (p01_paranoid)."""
    text = ctx.files[rel]
    code = _ext(rel) in CODE_EXT
    for m in PHP_DEFINE_RE.finditer(text):
        yield m.group(2), m.start(4), m.end(4), True
    for m in QUOTED_RE.finditer(text):
        yield m.group(1), m.start(3), m.end(3), True
    for m in PAIR_RE.finditer(text):
        if not re.fullmatch(r"[a-z]+", m.group(4)):    # ('password', 'encoded') is a call, not a credential
            yield m.group(2), m.start(4), m.end(4), True
    for m in XML_KV_RE.finditer(text):
        yield m.group(1), m.start(2), m.end(2), True
    for m in XML_ELEM_RE.finditer(text):
        yield m.group(1).split(":")[-1], m.start(2), m.end(2), True
    for m in FLAG_RE.finditer(text):
        if "://" not in text[max(0, m.start() - 40):m.start()]:
            yield m.group(1), m.start(3), m.end(3), True
    for m in UNQUOTED_RE.finditer(text):
        if code and (m.start() == 0 or text[m.start() - 1] not in ";?&"):
            continue                                   # bare values in code only inside query / connection strings
        yield m.group(1), m.start(2), m.end(2), False


def iter_cred_assignments(ctx, rel: str):
    """(kind, value start, value end, quoted) for assignments whose key is a credential name."""
    for name, s, e, quoted in iter_assignments(ctx, rel):
        ls, le = ctx.line_bounds(rel, s)
        if le - ls > 500:
            continue                                   # minified / generated line
        kind = cred_name(name)
        if kind:
            yield kind, s, e, quoted


@register("g01_cred_assign")
def g01_cred_assign(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        low = text.lower()
        if not any(w in low for w in CRED_HINTS):
            continue
        for kind, s, e, quoted in iter_cred_assignments(ctx, rel):
            if value_ok(text[s:e], kind, rel, quoted):
                _emit(ctx, out, seen, rel, s, e, kind, "g01_cred_assign")
    return cands + out


# ============================================================================================ 3. key files by name

KEYFILE_NAME_RE = re.compile(r"(?i)^(?:[\w.-]*\.(?:key|secret|secrets|keyfile|token)|master\.key|secret_key(?:_base)?|"
                             r"\.?secret(?:s|_key)?|\.?token|keyfile)$")
KEY_LINE_RE = re.compile(r"^[ \t]*([A-Za-z0-9+/=_-]{16,512})[ \t]*\r?$", re.M)


@register("g01_key_files")
def g01_key_files(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        base = rel.rsplit("/", 1)[-1]
        if not KEYFILE_NAME_RE.match(base) or len(text) > 8192 or "-----BEGIN" in text:
            continue
        lines = [ln for ln in text.splitlines() if ln.strip()]
        toks = list(KEY_LINE_RE.finditer(text))
        if not lines or len(toks) != len(lines):
            continue                                   # only files that are nothing but key tokens
        for m in toks:
            v = m.group(1)
            if len(set(v)) >= 10 and re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "secret", "g01_key_files")
    return cands + out


# ============================================================================================ 4. general PII

FILE_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "js", "mjs", "ts", "css", "scss", "less", "py", "rb",
             "go", "java", "class", "json", "xml", "yml", "yaml", "md", "txt", "html", "htm", "php", "sh", "bat", "exe",
             "dll", "so", "lock", "map", "min", "vue", "jsx", "tsx", "pdf", "zip", "gz", "tar", "woff", "woff2", "ttf"}

PHONE_US_RE = re.compile(r"(?<![\w+/.=:#-])(?:\+?1[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}"
                         r"(?:[ ]?(?:x|ext\.?)[ ]?\d{1,5})?(?![\w.]?\d)")
PHONE_CUE_RE = re.compile(r"(?i)\b(?:phone|tel|telephone|mobile|cell|fax|telefon|telefono|teléfono|téléphone|handy|"
                          r"mobil|portable|celular|móvil|movil|gsm|whatsapp)(?:[ _-]?(?:no|nr|number|nummer|num|#))?\.?"
                          r"[ \t]*[:=#][ \t]*[\"']?(\+?\(?\d[\d ().\/-]{5,22}\d)")


def phone_ok(v: str) -> bool:
    d = re.sub(r"\D", "", v)
    if not (7 <= len(d) <= 15):
        return False
    if re.search(r"(\d)\1{6,}", d) or "1234567" in d or "7654321" in d:
        return False
    if re.fullmatch(r"(?:19|20)\d\d[-/.](?:0[1-9]|1[0-2])[-/.]\d\d.*", v.strip()):
        return False                                   # a date
    return True


NAME_TOKEN = d10.NAME_TOKEN
PARTICLE = r"(?:van|von|de|del|der|den|da|di|du|le|la|dos|das|do|zu|van der|von der|de la|ter|ten|bin|al|el)"
GNAME = rf"{NAME_TOKEN}(?:[ ](?:[A-Z]\.|{PARTICLE}(?=[ ][A-ZÄÖÜ])|{NAME_TOKEN}|O'{NAME_TOKEN})){{0,3}}"
TITLE = r"(?:Mr|Mrs|Ms|Miss|Dr|Prof|Herr|Frau|Mme|Mlle|Sr|Sra|Srta|Dhr|Mevr)"

NAME_STOP = {w.lower() for w in d10.NOT_SURNAME} | d10.ROLE_WORDS | set("""
bank trust capital financial finance insurance holdings holding partners associates solutions systems technologies
international global national federal department division branch fund funds investments securities credit union
savings loan loans mortgage policy claim invoice payment transfer statement report agreement contract order number
date amount total balance reference ref code type status details detail information data name address phone email
mobile fax city state country zip postal street avenue road north south east west new old dear sir madam hello world
run build set get install update check tests deploy create delete add remove use setup upload download cache docker
python node java image login logout my your our their please thank thanks best regards kind hi hey welcome dashboard
project application app module package file files folder page home main master branch release production staging
development local remote public private true false yes no ok cancel submit save edit view open close start stop next
previous back first last all none other unknown general global settings config configuration options option value
values key keys token secret password user username admin root guest member members owner group groups role roles
company corporation limited llc inc ltd gmbh plc sa ag co the a an of and or for to in on at by with from via per
there everyone folks guys friends again back
""".split())


def gname_ok(v: str, need_known_first: bool, min_tokens: int = 2) -> bool:
    toks = [t for t in v.split() if not re.fullmatch(r"[A-Z]\.", t) and t.lower() not in
            ("van", "von", "de", "del", "der", "den", "da", "di", "du", "le", "la", "dos", "das", "do", "zu", "ter",
             "ten", "bin", "al", "el")]
    if not (min_tokens <= len(toks) <= 4):
        return False
    if any(t.lower().split("-")[0] in NAME_STOP or len(t) < 2 for t in toks):
        return False
    if d10.name_placeholder(v):
        return False
    if need_known_first and toks[0].lower().split("-")[0] not in d10.FIRST_NAMES:
        return False
    return True


STRONG_LABELS = (r"full[ _-]?name|customer[ _-]?name|client[ _-]?name|account[ _-]?holder(?:[ _-]?name)?|"
                 r"account[ _-]?name|holder[ _-]?name|beneficiary(?:[ _-]?name)?|payee(?:[ _-]?name)?|"
                 r"payer(?:[ _-]?name)?|remitter|applicant(?:[ _-]?name)?|co-?applicant|borrower(?:[ _-]?name)?|"
                 r"co-?borrower|guarantor|insured(?:[ _-]?name)?|policy[ _-]?holder|patient(?:[ _-]?name)?|"
                 r"employee[ _-]?name|contact[ _-]?(?:name|person)|recipient[ _-]?name|sender[ _-]?name|"
                 r"card[ _-]?holder(?:[ _-]?name)?|signed[ _-]?by|prepared[ _-]?by|approved[ _-]?by|"
                 r"authori[sz]ed[ _-]?by|requested[ _-]?by|submitted[ _-]?by|reviewed[ _-]?by|witness|"
                 r"debtor(?:[ _-]?name)?|creditor(?:[ _-]?name)?|nombre(?: completo)?|nom complet|"
                 r"titular|beneficiario|bénéficiaire|destinataire|kontoinhaber(?:in)?|empfänger|begünstigter|"
                 r"ansprechpartner(?:in)?|intestatario|nome completo|naam|tenaamstelling|rekeninghouder")
SINGLE_LABELS = (r"first[ _-]?name|last[ _-]?name|given[ _-]?name|family[ _-]?name|surname|vorname|nachname|"
                 r"prénom|prenom|apellidos?|cognome|voornaam|achternaam|sobrenome")
WEAK_LABELS = r"name|from|to|owner|contact|client|customer|manager|agent|holder|representative|signature|user|employee"
LABEL_RE = re.compile(rf"(?<![\w-])(?i:({STRONG_LABELS})|({SINGLE_LABELS})|({WEAK_LABELS}))[\"']?[ \t]*(?:[:=]|=>)"
                      rf"[ \t]*[\"'`]?(?:{TITLE}\.?[ ])?({GNAME})(?![\w@-])")
SALUTE_RE = re.compile(rf"(?<![\w-])(?:Dear|Hi|Hello|Hey|Hallo|Liebe|Lieber|Sehr geehrte[r]?|Bonjour|Cher|Chère|"
                       rf"Estimad[oa]|Querid[oa]|Hola|Caro|Cara|Gentile|Egregio|Beste|Geachte|Prezad[oa]|Olá)"
                       rf"[ \t]+(?:{TITLE}\.?[ \t]+)?({GNAME})(?=[ \t]*(?:[,:;!]|\r?$))", re.M)
HONORIFIC_RE = re.compile(rf"(?<![\w-]){TITLE}\.?[ \t]+({GNAME})(?![\w@-])")
SIGNOFF_RE = re.compile(
    r"(?im)^[ \t>]*(?:best regards|kind regards|warm regards|regards|best wishes|sincerely(?: yours)?|"
    r"yours sincerely|yours truly|yours faithfully|many thanks|thanks|thank you|cheers|best|respectfully|"
    r"mit freundlichen grüßen|freundliche grüße|viele grüße|beste grüße|liebe grüße|gruß|grüße|cordialement|"
    r"bien à vous|salutations|atentamente|saludos(?: cordiales)?|un saludo|cordiali saluti|distinti saluti|saluti|"
    r"met vriendelijke groet(?:en)?|groeten|atenciosamente|cumprimentos)[ \t]*[,.!]?[ \t]*\r?\n"
    rf"[ \t>]*(?-i:({GNAME}))[ \t]*\r?$")
NAME_KEY_RE = re.compile(
    r"(?i:[\"']?((?:full|customer|client|holder|beneficiary|payee|payer|contact|employee|patient|recipient|sender|"
    r"borrower|applicant|owner|display|cardholder|debtor|creditor)_?name|account_?holder(?:_?name)?|"
    r"first_?name|last_?name|given_?name|family_?name|surname)[\"']?)\s*(?:=>|:=|[:=])\s*([\"'`])"
    rf"({GNAME})\2")
XML_NAME_RE = re.compile(
    r"<(?:[\w-]+:)?(?i:(nm|name|full_?name|first_?name|last_?name|given_?name|family_?name|surname|"
    r"(?:customer|client|holder|beneficiary|payee|payer|contact|person|debtor|creditor|account_?holder)_?name|"
    rf"account_?holder))(?:\s[^<>\n]*)?>[ \t]*({GNAME})[ \t]*</")

EN_TYPES = (r"Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd|Way|Court|Ct|Place|Pl|Terrace|Ter|Close|"
            r"Crescent|Cres|Square|Sq|Parkway|Pkwy|Highway|Hwy|Circle|Cir|Trail|Trl|Row|Mews|Gardens|Grove|Hill|"
            r"Walk|Plaza|Alley|Loop|Pike|Point|Ridge|View|Wharf|Quay")
CAPW = r"[A-Z][a-zA-Z'’.-]*"
CITY = r"[A-ZÀ-Ý][\wÀ-ÿ'’.-]+(?:[ \t-][A-ZÀ-Ý][\wÀ-ÿ'’.-]+){0,2}"
POST = r"(?:[A-Z]{2}[ \t]+\d{5}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]?[ \t]?\d[A-Z]{2}|\d{5}(?:-\d{4})?|[A-Z]\d[A-Z][ \t]?\d[A-Z]\d)"
COUNTRY = (r"(?:,?[ \t]*(?:USA|U\.S\.A?\.|US|United States|UK|United Kingdom|England|Scotland|Wales|Ireland|Canada|"
           r"Australia|New Zealand|India|Germany|Deutschland|France|Spain|España|Italy|Italia|Netherlands|"
           r"Nederland|Switzerland|Schweiz|Austria|Österreich|Belgium|Portugal|Brasil|Brazil))?")
EN_ADDR_RE = re.compile(
    rf"(?<![\w.-])\d{{1,6}}[A-Za-z]?(?:-\d{{1,4}})?[ \t]+(?:(?:N|S|E|W|NE|NW|SE|SW|North|South|East|West)\.?[ \t]+)?"
    rf"(?:{CAPW}|\d{{1,3}}(?:st|nd|rd|th))(?:[ \t]+{CAPW}){{0,3}}[ \t]+(?:{EN_TYPES})\b\.?(?:[ \t]+(?:N|S|E|W|NE|NW|SE|SW)\b\.?)?"
    rf"(?:,?[ \t]*(?:Apt|Apartment|Suite|Ste|Unit|Flat|Floor|Fl|Room|Rm|Bldg|Building|#)\.?[ \t]*#?[\w-]{{1,6}})?"
    rf"(?:,[ \t]*{CITY})?(?:,?[ \t]*{POST})?{COUNTRY}")
EU_SUFFIX = (r"straße|strasse|str\.|weg|allee|platz|gasse|ring|damm|ufer|chaussee|steig|pfad|markt|graben|kai|"
             r"laan|straat|gracht|plein|kade|dreef|singel|vej|gatan|vägen|veien|gata|utca|ulica")
EU_ADDR_RE = re.compile(
    rf"(?<![\w-])(?:[A-ZÄÖÜ][\wäöüß.'-]*[ \t-]){{0,2}}[A-ZÄÖÜ][\wäöüßÄÖÜ-]*(?:{EU_SUFFIX})[ \t]+\d{{1,4}}[ \t]?[a-zA-Z]?"
    rf"(?:[-/]\d{{1,4}}[a-zA-Z]?)?(?![\w.])(?:,?[ \t]*(?:[A-Z]{{1,2}}-)?\d{{4,5}}[ \t]+{CITY})?{COUNTRY}")
ROM_TYPES = (r"Rue|Avenue|Av\.|Boulevard|Bd|Allée|Place|Chemin|Impasse|Quai|Calle|C/|Avda\.?|Avenida|Plaza|Paseo|"
             r"Camino|Carrer|Carretera|Via|Viale|Piazza|Piazzale|Corso|Largo|Vicolo|Rua|Travessa|Praça|Alameda")
ROM_ADDR_RE = re.compile(
    rf"(?<![\w-])(\d{{1,4}}(?:[ \t]?(?:bis|ter|[a-z]))?,?[ \t]+)?(?:{ROM_TYPES})[ \t]+"
    rf"(?:(?:de la|de l'|de los|de las|del|della|delle|dei|degli|des|du|de|di|da|do|dos|das|d')[ \t]?)?"
    rf"[A-ZÀ-Ý][\wÀ-ÿ'’-]+(?:[ \t]+(?:(?:de|du|des|la|del|della|di|da|do|dos|das)[ \t]+)?[A-ZÀ-Ý][\wÀ-ÿ'’-]+){{0,3}}"
    rf"(,?[ \t]+(?:n[º°o]\.?[ \t]*)?\d{{1,4}}[a-zA-Z]?)?(?![\w.])(?:,?[ \t]*\d{{4,5}}(?:-\d{{3}})?[ \t]+{CITY})?{COUNTRY}")
ADDR_CUE_RE = re.compile(
    r"(?<![\w-])(?i:(?:home |billing |shipping |mailing |postal |residential |registered |correspondence |delivery |street |"
    r"business |office |permanent |current )?address|street|adresse|anschrift|wohnort|wohnadresse|dirección|"
    r"direccion|domicilio|indirizzo|morada|endereço|endereco|adres)[\"']?[ \t]*(?:[:=]|=>)[ \t]*[\"'`]?"
    r"([^\n\"'`;|<>{}\[\]]{6,120})")


NOT_POSTAL_RE = re.compile(r"(?i)(?:ip|ipv4|ipv6|e-?mail|mail|mac|web|server|bind|listen|remote|local|memory|base|"
                           r"wallet|contract|return|from|to|host|proxy|gateway|broadcast|network|physical|virtual|"
                           r"start|end|target|source|dest|destination|node|peer|bitcoin|eth|ether|public|private|"
                           r"socket|hardware|link|net|cluster|endpoint|service|redis|smtp|api|url|http)[ _.-]?$")


def addr_value_ok(v: str) -> bool:
    v = v.strip(" \t,.")
    if not re.search(r"\d", v) or len(re.findall(r"[A-Za-zÀ-ÿ]", v)) < 4:
        return False
    if re.search(r"://|@|\b0x[0-9a-f]|\d+\.\d+\.\d+\.\d+|localhost|[0-9a-f]{2}(?::[0-9a-f]{2}){3,}|::", v, re.I):
        return False
    if re.search(r"[(){}=$\\]|\b(?:null|none|undefined|true|false)\b", v):
        return False
    return True


# LABEL_RE and NAME_KEY_RE try a long case-insensitive alternation at every position (slow on large repos);
# both need a key just before a separator that is followed by a capitalised value, so they are only tried
# (anchored) at the word starts in the few characters before such a separator.
SEP_CAP_RE = re.compile(r"(?:=>|:=|[:=])\s*[\"'`]?[A-ZÄÖÜÉÈÁÀÓÍÚŁŚŻ]")
WORD_START_RE = re.compile(r"(?<![\w-])[A-Za-zÀ-ÿ]")


def anchored(rx, text: str, back: int = 48):
    """Matches of rx that contain a SEP_CAP_RE hit and start at a word start at most `back` chars before it."""
    last = -1
    for h in SEP_CAP_RE.finditer(text):
        for w in WORD_START_RE.finditer(text, max(0, h.start() - back, last), h.start()):
            m = rx.match(text, w.start())
            if m and m.start() <= h.start() < m.end():
                last = m.end()
                yield m
                break


@register("g01_pii_general")
def g01_pii_general(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        # ---- emails
        if "@" in text:
            for m in d10.EMAIL_RE.finditer(text):
                local, domain = m.group(1), m.group(2)
                if domain.rsplit(".", 1)[-1].lower() in FILE_TLDS or d10.email_kind(local, domain) != "personal":
                    continue
                if text[max(0, m.start() - 1):m.start()] == ":" and "://" in text[max(0, m.start() - 80):m.start()]:
                    continue                           # user:pass@host in a URL (url_credentials owns it)
                _emit(ctx, out, seen, rel, m.start(), m.end(), "email", "g01_pii_general")
        # ---- phones
        for rx in (d10.PHONE_INTL_RE, PHONE_US_RE):
            for m in rx.finditer(text):
                if phone_ok(m.group(0)):
                    _emit(ctx, out, seen, rel, m.start(), m.end(), "phone", "g01_pii_general")
        for m in PHONE_CUE_RE.finditer(text):
            if phone_ok(m.group(1)):
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "phone", "g01_pii_general")
        for m in d10.PHONE_NAT_RE.finditer(text):
            if phone_ok(m.group(0)) and d10.PHONE_CTX_RE.search(ctx.line_text(rel, m.start())):
                _emit(ctx, out, seen, rel, m.start(), m.end(), "phone", "g01_pii_general")
        # ---- names
        for m in anchored(LABEL_RE, text):
            v = m.group(4)
            ok = (gname_ok(v, False) if m.group(1) else gname_ok(v, False, 1) if m.group(2)
                  else gname_ok(v, True))
            if ok:
                _emit(ctx, out, seen, rel, m.start(4), m.end(4), "person_name", "g01_pii_general")
        for rx, gi, min_tok in ((SALUTE_RE, 1, 1), (HONORIFIC_RE, 1, 1), (SIGNOFF_RE, 1, 2)):
            for m in rx.finditer(text):
                if gname_ok(m.group(gi), False, min_tok):
                    _emit(ctx, out, seen, rel, m.start(gi), m.end(gi), "person_name", "g01_pii_general")
        for m in anchored(NAME_KEY_RE, text):
            single = re.search(r"(?i)first|last|given|family|surname", m.group(1))
            if gname_ok(m.group(3), False, 1 if single else 2):
                _emit(ctx, out, seen, rel, m.start(3), m.end(3), "person_name", "g01_pii_general")
        if "<" in text:
            for m in XML_NAME_RE.finditer(text):
                tag = m.group(1).lower()
                single = re.search(r"first|last|given|family|surname", tag)
                if gname_ok(m.group(2), tag in ("name", "nm"), 1 if single else 2):
                    _emit(ctx, out, seen, rel, m.start(2), m.end(2), "person_name", "g01_pii_general")
        # ---- street addresses
        for m in EN_ADDR_RE.finditer(text):
            _emit(ctx, out, seen, rel, m.start(), m.end(), "address", "g01_pii_general")
        for m in EU_ADDR_RE.finditer(text):
            street = re.match(r"[^\d]*?(\S+)[ \t]+\d", m.group(0))
            if street and re.search(r"(?i)ring$", street.group(1)) and len(street.group(1)) < 10:
                continue                               # String 2, Spring 2024, Keyring 1: not street names
            _emit(ctx, out, seen, rel, m.start(), m.end(), "address", "g01_pii_general")
        for m in ROM_ADDR_RE.finditer(text):
            if m.group(1) or m.group(2):               # a house number before or after the street name
                _emit(ctx, out, seen, rel, m.start(), m.end(), "address", "g01_pii_general")
        for m in ADDR_CUE_RE.finditer(text):
            v = m.group(1)
            if addr_value_ok(v) and not NOT_POSTAL_RE.search(text[max(0, m.start() - 14):m.start()]):
                s = m.start(1)
                e = s + len(v.rstrip(" \t,."))
                _emit(ctx, out, seen, rel, s, e, "address", "g01_pii_general")
    return cands + out
