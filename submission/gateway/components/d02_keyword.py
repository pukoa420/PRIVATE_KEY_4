"""D-02 keyword context v2: per-file-type assignment grammar + key-name tiers + value-shape filters.

Idea: a secret is usually the value side of an
assignment-like construct. Which constructs count depends on the file type:

  code (py/js/ts/java/go/rb/php/cs/...)  value must be a quoted string literal:
        key = "v"   key: "v"   key := "v"   key => "v"   "key": "v"   f(key="v")   {"key", "v"}
        setKey("v") / .key("v")  (setter call with a literal)
  config / prose (yaml/ini/.env/.properties/toml/txt/md/sh/...)  unquoted values allowed:
        key = v   key: v   KEY=v   export KEY=v   <tag key="v">
  comment lines inside code are treated like prose (the masker keeps code outside literals safe anyway)
  CLI flags anywhere: --password=v  --token v  -p v (only after a strong flag name)

Key names are split into words (camelCase / snake / kebab / dotted) and put in a tier:
  strong   password, secret, token, api key, credential, private/access/... key, salt, nonce, otp, ...
  medium   generic secret-ish words (phrase, unlock, signing, cipher, seed, ...): value must not look like a word
  generic  any other name: only a value that is secret-SHAPED (long hex, mixed-class high-entropy token)
  deny     names that describe metadata, not a secret (…_env, …_path, …_algo, …_at, …_header, …_name, …)

Values are filtered: placeholders, ${VAR}/$VAR/%VAR%, env lookups, function calls, type hints, booleans,
numbers/versions/dates, file paths, URLs without credentials, UPPER_SNAKE env names, hash notations.

Components:
  d02_kw         the extractor described above
"""
from __future__ import annotations

import math
import re
from collections import Counter

from gateway.registry import register

# ------------------------------------------------------------------ file types

CODE_EXT = {".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs",
            ".kt", ".kts", ".scala", ".swift", ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".m", ".mm",
            ".groovy", ".gradle", ".dart", ".lua", ".pl", ".pm", ".r", ".vue", ".svelte", ".fs", ".vb", ".clj",
            ".ex", ".exs", ".erl", ".hs", ".jl", ".nim", ".zig", ".sol", ".json", ".ipynb"}
LOCK_NAMES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "cargo.lock", "poetry.lock",
              "composer.lock", "gemfile.lock", "pipfile.lock", "npm-shrinkwrap.json", "packages.lock.json")


def suffix(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def is_lock_file(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name in LOCK_NAMES or name.endswith((".lock", ".sum"))


COMMENT_START = re.compile(r"^\s*(?:#|//|/\*|\*|--|;|<!--|rem\s)", re.I)
TOKENISH = re.compile(r"^[A-Za-z0-9+/=_\-.!@#$%^&*~?]+$")
COLOR = re.compile(r"^#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
# a value that names the secret instead of being one: secret-refresh-token, test-password, resource_owner_secret
NAMES_SECRET = re.compile(r"(?i)pass(?:word|wd)|secret|token|api[_\-]?key|credential|private[_\-]?key")
DOMAINISH = re.compile(r"(?i)[a-z0-9\-]+\.(?:com|org|net|io|de|dev|app|gov|edu|co|uk|us|cloud|local|internal|"
                       r"html?|php|aspx?|jsp|json|xml|ya?ml|js|ts|py|java|go|rb|txt|md|png|jpe?g|gif|svg|css)\b")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HOSTPORT = re.compile(r"(?i)localhost|127\.0\.0\.1|0\.0\.0\.0|:\d{2,5}(?:/|$)")
_WORDRUN = re.compile(r"[A-Z]?[a-z]{3,}|[A-Z]{2,}(?![a-z])")

# ------------------------------------------------------------------ key names

_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")

# whole-word (or word-prefix) markers of a secret
STRONG_WORDS = {
    "password", "passwd", "passwort", "passphrase", "pwd", "pass", "pw", "pword", "secret", "secrets", "token",
    "tokens", "apikey", "apikeys", "credential", "credentials", "cred", "creds", "salt", "nonce", "otp", "totp",
    "hotp", "mfa", "jwt", "bearer", "hmac", "dsn", "privkey", "passcode", "pin", "secretkey", "accesskey",
    "privatekey", "authkey", "authtoken", "sessionkey", "kennwort", "passw", "signingkey", "masterkey",
    "encryptionkey",
}
# secret-ish but also used for non-secret settings (auth: basic, webhook: url): value must not be a word
WEAK_WORDS = {"auth", "authorization", "webhook", "pin", "mfa", "otp", "totp", "hotp", "jwt", "bearer", "hmac",
              "dsn", "connstr", "license"}
# substrings that make a long single token strong (DBPASSWORD, APISECRET, MYTOKEN)
STRONG_SUBSTR = ("password", "passwd", "passphrase", "secret", "token", "apikey", "credential", "privatekey",
                 "accesskey", "secretkey", "authkey", "passcode", "kennwort")
# "<word> key" pairs that are NOT secrets
KEY_NOT_SECRET_PREV = {"public", "pub", "primary", "foreign", "sort", "partition", "cache", "map", "lookup",
                       "translation", "i18n", "message", "msg", "row", "column", "col", "hot", "short", "shortcut",
                       "keyboard", "dict", "hash", "index", "idx", "unique", "composite", "range", "sharding",
                       "routing", "group", "object", "item", "entry", "react", "js", "registry", "storage",
                       "local", "s3", "bucket", "field", "attr", "attribute", "prop", "property", "config",
                       "setting", "settings", "env", "label", "translate", "menu", "list", "data", "state",
                       "store", "redis", "metric", "metrics", "event", "type", "kind", "name", "id", "the", "a",
                       "of", "dedup", "dedupe", "idempotency", "natural", "surrogate", "next", "prev", "first",
                       "last", "this", "self", "my", "new", "old", "ssh_pub", "gpg_pub", "peer", "selected",
                       "expanded", "checked", "open", "active", "default", "child", "parent", "node", "tree",
                       "record", "primary", "pair", "pub"}
# generic key names that carry test vectors / crypto parameters rather than secrets
GENERIC_SHORT_MIN = 3
MEDIUM_WORDS = {"phrase", "unlock", "signing", "sign", "signature", "seed", "cookie", "sid", "private", "priv",
                "magic", "serial", "activation", "keystore", "truststore", "vault", "shared"}
# last word of the key -> metadata about a secret, not the secret itself
DENY_LAST = {"env", "var", "variable", "name", "names", "path", "paths", "file", "files", "dir", "directory",
             "folder", "url", "uri", "endpoint", "host", "hostname", "port", "algo", "algorithm", "alg", "type",
             "types", "len", "length", "size", "at", "on", "date", "time", "timestamp", "expiry", "expires",
             "expiration", "ttl", "lifetime", "header", "headers", "field", "fields", "fingerprint", "format",
             "version", "prefix", "suffix", "count", "min", "max", "policy", "policies", "mode", "enabled",
             "enable", "disabled", "required", "label", "description", "desc", "hint", "timeout", "scope",
             "scopes", "issuer", "audience", "kid", "regex", "pattern", "placeholder", "example", "template",
             "source", "location", "provider", "class", "method", "strategy", "rotated", "rotation", "rotate",
             "valid", "validity", "generator", "encoding", "charset", "column", "table", "index", "attr",
             "attribute", "param", "parameter", "message", "msg", "error", "errors", "title", "text", "help",
             "prompt", "question", "changed", "updated", "created", "used", "id", "ids", "uuid", "user",
             "username", "login_name", "email", "mail", "owner", "account", "region", "zone", "bucket",
             "level", "status", "state", "flag", "flags", "option", "options", "config", "cfg", "settings",
             "manager", "service", "handler", "factory", "builder", "helper", "util", "utils", "type_",
             "callback", "redirect", "store_type", "storetype", "rounds", "iterations", "cost", "bits",
             "strength", "complexity", "rules", "rule", "reset", "forgot", "storage", "backend", "hash",
             "hashed", "digest", "checksum", "sha", "sha1", "sha256", "md5", "encoded", "mask", "masked",
             "visible", "visibility", "input", "field_", "widget", "form", "view", "page", "button", "link",
             "dialog", "screen", "test", "tests", "spec", "mock", "fake", "dummy", "sample", "default_"}
# words anywhere in the key that make a GENERIC key metadata-like (no shape-only masking)
GENERIC_DENY_ANY = {"hash", "sha", "sha1", "sha256", "sha512", "md5", "digest", "checksum", "integrity",
                    "commit", "revision", "etag", "uuid", "guid", "color", "colour", "fingerprint", "sum",
                    "crc", "oid", "objectid", "build", "image", "font", "icon", "svg", "css", "class", "style",
                    "version", "id", "ids", "selector", "xpath", "query", "regex", "pattern", "path", "url",
                    "href", "src", "uri", "name", "label", "title", "description", "text", "msg", "message",
                    "locale", "lang", "test", "expected", "actual", "vector", "vectors", "nist", "kat", "iv",
                    "ciphertext", "plaintext", "msg", "data", "input", "output", "result", "count", "tag", "aad",
                    "mac", "ct", "pt", "cipher", "entropy", "personalization", "additional", "returned", "nonce",
                    "modulus", "exponent", "prime", "coefficient", "salt", "seed", "kat", "md", "hmac", "cmac",
                    "shared", "z", "x", "y", "qx", "qy", "msg", "digest", "signature", "sig", "cert", "csr"}


def key_words(key: str) -> list:
    key = key.strip("\"'`$@:")
    parts = re.split(r"[^A-Za-z0-9]+", key)
    words = []
    for p in parts:
        if not p:
            continue
        for w in _CAMEL.findall(p):
            words.append(w.lower())
    return words


def key_tier(key: str) -> str:
    """strong | medium | generic | deny"""
    words = key_words(key)
    if not words:
        return "generic"
    words = [w for w in words if not w.isdigit()] or words
    last = words[-1]
    joined = "".join(words)
    if re.search(r"tokeni[sz]|keyword|keyboard|keystroke|keypress|keycode|keymap|monkey|turkey|"
                 r"donkey|hockey|jockey|whiskey|passive|passenger|passage|bypass|compass|surpass|"
                 r"secretary|password_?(?:less|policy|strength|reset|change|hint|rule)", joined) \
            and not re.search(r"(?:access|refresh|auth|api|bearer|bot|deploy|service|session|id|csrf|"
                              r"xsrf|oauth|github|gitlab|slack|npm|pypi|personal|private|secret)tokens?$", joined):
        return "generic"
    if last in DENY_LAST or (len(words) >= 2 and last.isdigit() is False and last in ("at", "on")):
        return "deny"
    if len(words) >= 2 and words[-2] in ("is", "has", "use", "uses", "should", "allow", "require", "requires",
                                         "need", "needs", "show", "hide", "toggle", "enable", "disable",
                                         "max", "min", "num"):
        return "deny"
    if words[0] in ("is", "has", "use", "should", "allow", "require", "show", "hide", "toggle", "enable",
                    "disable", "num", "max", "min", "get", "on", "handle", "validate", "check", "verify",
                    "generate", "gen", "create", "update", "delete", "reset", "change", "forgot", "remove",
                    "read", "load", "fetch", "parse", "encode", "decode", "hash", "compare"):
        return "deny"
    if any(w in STRONG_WORDS for w in words):
        return "strong"
    if any(s in joined for s in STRONG_SUBSTR):
        return "strong"
    if words in (["key"], ["keys"]):
        return "medium"                      # bare `key` is mostly a dict key / identifier
    if any(w in WEAK_WORDS for w in words):
        return "medium"
    if last in ("key", "keys") or joined.endswith("key"):
        prev = words[-2] if len(words) >= 2 else ""
        if prev in KEY_NOT_SECRET_PREV:
            return "deny" if prev in ("public", "pub", "primary", "foreign") else "generic"
        return "strong"
    if any(w in MEDIUM_WORDS for w in words):
        return "medium"
    return "generic"


# ------------------------------------------------------------------ values

PLACEHOLDER = re.compile(
    r"^(?:<[^>]*>|\$\{.*\}|\$\(.*\)|\{\{.*\}\}|\{[\w.\-]*\}|%\(?[\w.]*\)?s?|%[\w.]+%|\$[A-Za-z_][\w.]*|"
    r"x{3,}|X{3,}|\*{3,}|\.{3,}|#{3,}|-{3,}|_{3,}|null|nil|none|undefined|true|false|yes|no|on|off|"
    r"changeme|change[_\-]?me|replace[_\-]?me|(?:value|val|foo|bar|baz|qux|test|demo|abc|xyz|key|pass|user|"
    r"admin|root|guest|secret|token|password|my|some|dummy|fake|sample|example)(?:[_\-]?(?:value|val|foo|bar|baz|"
    r"qux|test|demo|key|secret|token|pass|password|user))*[_\-]?\d*|your[_\-].*|my[_\-]?(?:password|secret|token|key).*|"
    r"example.*|sample.*|placeholder.*|dummy.*|fake.*|todo|fixme|tbd|n/?a|secret|password|passwd|token|"
    r"redacted|hidden|masked|empty|default|string|str|int|integer|bool|boolean|number|float|double|any|"
    r"object|bytes|char|list|dict|map|array|optional.*|required|string\[\]|void|function|func|lambda)$",
    re.I)
TYPE_HINT = re.compile(r"^(?:Optional|List|Dict|Union|Callable|Mapping|Sequence|Tuple|Set|Type|Literal|"
                       r"SecretStr|SecretBytes|Secret)\b")
UPPER_SNAKE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
NUMERIC = re.compile(r"^[+\-]?\d+(?:[.,:]\d+)*[a-zA-Z%]{0,3}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+\-]\d{2}:?\d{2})?)?$")
PATH = re.compile(r"^(?:~?/|\./|\.\./|[A-Za-z]:\\|\\\\)|^[\w.\-]+(?:/[\w.\-]+)+/?$|^[\w\-]+\.(?:pem|key|crt|cer|"
                  r"der|p12|pfx|jks|json|ya?ml|txt|env|ini|cfg|conf|properties|xml|toml|keystore|pub|gpg|asc)$",
                  re.I)
URL = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
URL_CRED = re.compile(r"^[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s@/]+@", re.I)
HASH_NOTATION = re.compile(r"^(?:\$(?:2[abxy]?|argon2\w*|pbkdf2[\w\-]*|scrypt|[156])\$|(?:sha\d*|md5|sha-\d+)[:\-]|"
                           r"SHA\d*:|\{(?:SSHA|SHA|MD5|CRYPT|bcrypt)\})", re.I)
ENV_LOOKUP = re.compile(r"(?:os\.environ|os\.getenv|getenv|process\.env|ENV\[|System\.getenv|\$ENV\{|env\(|"
                        r"Environment\.|settings\.|config\.|self\.|this\.)", re.I)
DOTTED_IDENT = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
B64ISH = re.compile(r"^[A-Za-z0-9+/_\-=.~]+$")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def classes(v: str) -> int:
    return (any(c.islower() for c in v) + any(c.isupper() for c in v) + any(c.isdigit() for c in v))


def word_like(v: str) -> bool:
    """A plain identifier / English-ish word: only letters (plus _ - .), no digits, one case or Capitalised
    or camelCase words."""
    if any(c.isdigit() for c in v):
        return False
    if not re.fullmatch(r"[A-Za-z][A-Za-z_\-.]*", v):
        return False
    return True


def identifier_like(v: str) -> bool:
    """camelCase / PascalCase / snake identifiers made of words (DestinationS3BucketName, __timestampIso8601):
    most letters sit in runs of 3+ lowercase letters that contain a vowel."""
    letters = sum(c.isalpha() for c in v)
    if not letters or HEX.match(v) or sum(c.isdigit() for c in v) > 0.2 * len(v):
        return False
    cov = sum(len(m.group(0)) for m in re.finditer(r"[A-Z]?[a-z]{3,}", v)
              if re.search(r"[aeiouy]", m.group(0).lower()))
    return cov >= 0.6 * letters


def b64_text(v: str) -> bool:
    """base64 that decodes to structured readable text (order:12792:offset:374, application/json)."""
    import base64
    import binascii
    core = v.strip()
    if len(core) < 12 or len(core) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", core):
        return False
    try:
        raw = base64.b64decode(core, validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        t = raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    if not all(32 <= ord(c) < 127 for c in t):
        return False
    return bool(re.search(r"[:/ =,{}\"]", t))


def random_letters(v: str) -> bool:
    """Letters-only string that is not pronounceable: few vowels or long consonant runs (qwkzrtbvnhxlmpd)."""
    if len(v) < 8 or not v.isalpha() or not v.isascii():
        return False
    if len(re.findall(r"[A-Z][a-z]{2,}", v)) >= 2 and identifier_like(v):
        return False                      # CamelCase words: SavingsPlanOfferingRateProperty
    low = v.lower()
    if len(set(low)) < 5:
        return False
    # letters that are rare in English words but common in uniform random strings
    rare = sum(c in "jqxzvkw" for c in low)
    if rare >= 2 and rare / len(low) >= 0.15:
        return True
    vowels = sum(c in "aeiouy" for c in low)
    return vowels / len(low) < 0.15


def secret_shaped(v: str, strict: bool = False) -> bool:
    """Value looks like generated key material regardless of its name."""
    n = len(v)
    if n < 16 or " " in v:
        return False
    if v.startswith(("/", "./", "~")) or "://" in v or DOMAINISH.search(v):
        return False
    if HEX.match(v):
        if n < 32 or v.isdigit() or len(set(v.lower())) < 10:
            return False
        # mostly digits with few letters is still hex; require letters and digits
        return any(c.isalpha() for c in v) and any(c.isdigit() for c in v)
    if not B64ISH.match(v):
        return False
    core = v.rstrip("=")
    if identifier_like(core) or b64_text(v):
        return False
    cl = classes(core)
    h = shannon(core)
    if strict:
        return len(core) >= 32 and cl == 3 and h >= 4.3
    if cl == 3 and len(core) >= 16 and h >= (3.6 if len(core) < 24 else 4.0):
        return True
    if cl == 2 and len(core) >= 24 and h >= 4.2 and any(c.isdigit() for c in core):
        return True
    return False


def value_ok(v: str, tier: str) -> bool:
    if not v or "\n" in v:
        return False
    if len(v) < 4:
        return False
    if len(v) > 600:
        return False
    if PLACEHOLDER.match(v) or TYPE_HINT.match(v):
        return False
    if v.endswith("\\") or "(" in v or ENV_LOOKUP.search(v):
        return False
    if any(c.isspace() for c in v):
        return False
    if URL.match(v) and not URL_CRED.match(v):
        return False
    if URL_CRED.match(v):
        return False                      # url_credentials handles the password part
    if UPPER_SNAKE.match(v) or DATE.match(v) or HASH_NOTATION.match(v):
        return False
    if NUMERIC.match(v) and (tier != "strong" or len(v) < 6 or "." in v):
        return False
    if PATH.match(v) and not secret_shaped(v):
        return False
    if DOTTED_IDENT.match(v) and not secret_shaped(v):
        return False
    if v[0] in "$%@&*!|" and len(v) < 12:
        return False
    if v.lower().startswith(("http", "www.", "file:", "mailto:", "data:", "javascript:")):
        return False
    low = v.lower()
    if len(set(low)) <= 2:
        return False
    if COLOR.match(v):
        return False
    if len(v) < 28 and NAMES_SECRET.search(v) and not secret_shaped(v):
        return False                      # secret-refresh-token, test-password, resource_owner_secret
    if v.startswith("//"):
        return False
    segs = re.split(r"[-_:]", v)
    if len(segs) >= 3 and sum(len(s) >= 3 and s.isalpha() and s.isupper() for s in segs) >= 2:
        return False                      # test-vector ids: KAS-ECC-CDH_K-163_C11, BOB_cf_sect571r1_PUB
    if tier == "strong":
        return True
    if UUID.match(v) or HOSTPORT.search(v) or "\\x" in v or "\\u" in v:
        return False
    if tier == "medium":
        return (not word_like(v) and not identifier_like(v)) or random_letters(v)
    return secret_shaped(v) or random_letters(v)


# ------------------------------------------------------------------ grammar

KEY = r"[A-Za-z_$@][\w.\-$@]{0,80}"
# key <sep> value : key optionally quoted, value quoted or bare
KV_RE = re.compile(
    r"(?P<kq>[\"'`]?)(?P<key>" + KEY + r")(?P=kq)\]?[^\S\n]*(?P<sep>:=|=>|::=|=|:)(?![=>])[^\S\n]*"
    r"(?:(?P<pre>[rbuRBUf]{0,2})(?P<q>[\"'`])(?P<qv>(?:\\.|(?!(?P=q))[^\\\n]){1,600}?)(?P=q)"
    r"|(?P<uv>[^\s\"'`,;)\]}{<>|]{1,600}))")
# "key", "value"   (map.put / setProperty / tuple)
PAIR_RE = re.compile(r"(?P<kq>[\"'])(?P<key>[A-Za-z_][\w.\-]{0,60})(?P=kq)[^\S\n]*,[^\S\n]*"
                     r"(?P<q>[\"'])(?P<qv>(?:\\.|(?!(?P=q))[^\\\n]){1,600}?)(?P=q)")
# setPassword("v") / .password("v") / withToken('v')
SETTER_RE = re.compile(r"(?:\b(?:set|with|put|add)_?|\.)(?P<key>[A-Za-z_]\w{1,60})\s*\(\s*"
                       r"(?P<q>[\"'])(?P<qv>(?:\\.|(?!(?P=q))[^\\\n]){1,600}?)(?P=q)\s*[,)]")
# .NET / XML settings: <add key="DbPassword" value="v"/>, <entry name="token" value="v"/>
XML_KV_RE = re.compile(r"\b(?:key|name)\s*=\s*[\"'](?P<key>[\w.\-:]{1,80})[\"']\s+(?:value|content)\s*=\s*"
                       r"(?P<q>[\"'])(?P<qv>[^\"'\n]{1,600})(?P=q)")
# CLI flags: --password=v, --password v, -p v (strong flags only)
FLAG_RE = re.compile(r"(?<![\w\-])--?(?P<key>[A-Za-z][\w\-]{0,40})(?:=|[^\S\n]+)(?P<q>[\"']?)"
                     r"(?P<v>[^\s\"'`;|&<>()]{1,300})(?P=q)")
SHORT_PW_FLAG = re.compile(r"(?<![\w\-])-p(?P<v>[^\s\"'`;|&<>\-][^\s\"'`;|&<>]{3,100})")
# prose: "<secret word> ... is|was|still|->|: <value>"
PROSE_RE = re.compile(
    r"(?i)\b(?P<key>pass(?:word|wd|phrase|code)?|pwd|login|secret|token|api[ _\-]?key|credentials?|"
    r"unlock code)\b[^\n]{0,24}?(?:\b(?:is|was|still|are|=|:)\b|->|=|:)[^\S\n]*"
    r"(?P<q>[\"'`]?)(?P<v>[^\s\"'`,;)]{4,300})(?P=q)")
# prose without a secret word: "... -> X", "... still X, rotate it" (value must look random)
PROSE_ANY_RE = re.compile(r"(?:->|=>|\b(?:is|was|still|now|use|try)\b|:)[^\S\n]*(?P<q>[\"'`]?)"
                          r"(?P<v>[A-Za-z0-9+/=_\-.!@#$%^&*~?\[\]]{8,200})(?P=q)(?=[^\S\n]*(?:[,.;)]|$|[^\S\n]))")
# Authorization: Basic xxx / Bearer xxx / NTLM xxx
AUTH_SCHEME_RE = re.compile(r"(?i)\b(?:basic|bearer|token|ntlm|negotiate|digest)[^\S\n]+"
                            r"(?P<v>[A-Za-z0-9+/._~\-]{8,}={0,2})")
# curl -u user:pass / --user user:pass
CURL_USER_RE = re.compile(r"(?<![\w\-])(?:-u|--user|--proxy-user)[^\S\n]+[\"']?[^\s:\"'@]{1,64}:"
                          r"(?P<v>[^\s\"'@]{3,200})")
# SQL: IDENTIFIED BY x / PASSWORD 'x'; PowerShell: ConvertTo-SecureString 'x'
SQL_PW_RE = re.compile(r"(?i)\b(?:identified\s+by|with\s+password|password\s*=?)\s+(?P<q>[\"'`]?)"
                       r"(?P<v>[^\s\"'`;,)]{3,200})(?P=q)")
SECURESTRING_RE = re.compile(r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?P<q>[\"'])(?P<v>[^\"'\n]{3,200})(?P=q)")
# "a" + "b" continuation after a quoted value
CONCAT_RE = re.compile(r"[^\S\n]*\+[^\S\n]*(?P<q>[\"'])(?P<v>(?:\\.|(?!(?P=q))[^\\\n]){1,300}?)(?P=q)")
# a long secret-shaped token anywhere in a comment line
TOKEN_RE = re.compile(r"(?<![\w+/=\-.])[A-Za-z0-9+/_\-]{16,}={0,2}(?![\w+/=\-])")


def _line_iter(text: str, max_line: int):
    pos = 0
    n = len(text)
    while pos <= n:
        e = text.find("\n", pos)
        if e < 0:
            e = n
        if e - pos <= max_line:
            yield pos, text[pos:e]
        pos = e + 1


SCORES = {"strong": 0.8, "medium": 0.7, "generic": 0.65}


@register("d02_kw")
def d02_kw(ctx, cands, params):
    """params:
      generic (true)     shape-only masking for unknown key names
      medium (true)      medium-tier key words
      prose (true)       "<secret word> is <value>" in comments / prose
      comment_tokens (true) secret-shaped tokens anywhere in a comment line
      flags (true)       CLI flags
      pairs (true)       "key", "value" pairs and setter calls in code
      strong_score / medium_score / generic_score
      max_line (5000)
    """
    gen_on = params.get("generic", True)
    med_on = params.get("medium", True)
    prose_on = params.get("prose", True)
    ctok_on = params.get("comment_tokens", True)
    flags_on = params.get("flags", True)
    pairs_on = params.get("pairs", True)
    sc = {"strong": float(params.get("strong_score", SCORES["strong"])),
          "medium": float(params.get("medium_score", SCORES["medium"])),
          "generic": float(params.get("generic_score", SCORES["generic"]))}
    max_line = int(params.get("max_line", 5000))
    seen = set()

    concat_on = params.get("concat", True)
    headers_on = params.get("headers", True)
    prose_any_on = params.get("prose_any", True)

    def add(rel, s, e, tier, src, key, group=""):
        if (rel, s, e) in seen or e <= s:
            return
        seen.add((rel, s, e))
        kind = _kind(key, tier)
        cands.append(ctx.candidate(rel, s, e, kind=kind, score=sc[tier], source="d02_kw", group=group,
                                   features={"key": key[:60], "tier": tier, "rule": src}))

    for rel, text in ctx.files.items():
        ext = suffix(rel)
        in_code = ext in CODE_EXT
        lock = is_lock_file(rel)
        for ls, line in _line_iter(text, max_line):
            if not line.strip():
                continue
            is_comment = bool(COMMENT_START.match(line))
            need_quote = in_code and not is_comment
            # ---- key <sep> value
            for m in KV_RE.finditer(line):
                key = m.group("key")
                if m.group("q"):
                    v, vs = m.group("qv"), m.start("qv")
                    if m.group("q") == "`" and "${" in v:
                        continue
                else:
                    if need_quote:
                        continue
                    v, vs = m.group("uv"), m.start("uv")
                tier = key_tier(key)
                if tier == "deny" or (tier == "medium" and not med_on):
                    continue
                if tier == "generic":
                    if not gen_on or lock:
                        continue
                    kw = set(key_words(key))
                    if kw & GENERIC_DENY_ANY or sum(c.isalpha() for c in key) < GENERIC_SHORT_MIN:
                        continue
                if v.lower() == key.lower() or v.lower().endswith("." + key.lower()):
                    continue
                parts = [(vs, v)]
                if concat_on and m.group("q") in ("\"", "'"):
                    pos = m.end()
                    while True:
                        c = CONCAT_RE.match(line, pos)
                        if not c:
                            break
                        parts.append((c.start("v"), c.group("v")))
                        pos = c.end()
                if len(parts) > 1:
                    joined = "".join(p for _, p in parts)
                    if value_ok(joined, tier):
                        g = f"d02cat:{rel}:{ls + vs}"
                        for ps, pv in parts:
                            add(rel, ls + ps, ls + ps + len(pv), tier, "concat", key, group=g)
                    continue
                if not value_ok(v, tier):
                    continue
                add(rel, ls + vs, ls + vs + len(v), tier, "kv", key)
            # ---- "key", "value" and setter calls (code)
            if pairs_on and in_code:
                for rx in (PAIR_RE, SETTER_RE):
                    for m in rx.finditer(line):
                        key = m.group("key")
                        tier = key_tier(key)
                        if tier != "strong":
                            continue
                        v = m.group("qv")
                        if line[m.end():].lstrip().startswith(":") or word_like(v) or identifier_like(v):
                            continue
                        if not value_ok(v, tier):
                            continue
                        add(rel, ls + m.start("qv"), ls + m.end("qv"), tier, "pair", key)
            # ---- <add key="..." value="...">
            if "value" in line or "content" in line:
                for m in XML_KV_RE.finditer(line):
                    key = m.group("key")
                    tier = key_tier(key)
                    if tier == "deny" or (tier == "generic" and not gen_on) or (tier == "medium" and not med_on):
                        continue
                    v = m.group("qv")
                    if not value_ok(v, tier):
                        continue
                    add(rel, ls + m.start("qv"), ls + m.end("qv"), tier, "xml", key)
            # ---- Authorization schemes, curl -u, SQL / PowerShell passwords
            if headers_on:
                for m in AUTH_SCHEME_RE.finditer(line):
                    v = m.group("v")
                    if word_like(v) or identifier_like(v) or not value_ok(v, "medium"):
                        continue
                    add(rel, ls + m.start("v"), ls + m.end("v"), "strong", "auth_scheme", "auth_token")
                if "-u" in line or "--user" in line or "--proxy-user" in line:
                    for m in CURL_USER_RE.finditer(line):
                        v = m.group("v")
                        if value_ok(v, "strong"):
                            add(rel, ls + m.start("v"), ls + m.end("v"), "strong", "curl_user", "password")
                for rx in (SQL_PW_RE, SECURESTRING_RE):
                    for m in rx.finditer(line):
                        v = m.group("v")
                        if word_like(v) and not random_letters(v):
                            continue
                        if value_ok(v, "strong"):
                            add(rel, ls + m.start("v"), ls + m.end("v"), "strong", "sql_pw", "password")
            # ---- CLI flags
            if flags_on and "-" in line:
                for m in FLAG_RE.finditer(line):
                    key = m.group("key")
                    if key_tier(key) != "strong":
                        continue
                    v = m.group("v")
                    if v.startswith("-") or not value_ok(v, "strong"):
                        continue
                    add(rel, ls + m.start("v"), ls + m.end("v"), "strong", "flag", key)
                if re.search(r"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b", line):
                    for m in SHORT_PW_FLAG.finditer(line):
                        v = m.group("v")
                        if value_ok(v, "strong"):
                            add(rel, ls + m.start("v"), ls + m.end("v"), "strong", "flag", "p")
            # ---- comments / prose
            if (is_comment or not in_code) and prose_on:
                for m in PROSE_RE.finditer(line):
                    v = m.group("v")
                    key = m.group("key")
                    if not TOKENISH.match(v) or not value_ok(v, "medium"):
                        continue
                    if not random_letters(v) and (word_like(v) or classes(v) < 2 or identifier_like(v)):
                        continue
                    add(rel, ls + m.start("v"), ls + m.end("v"), "medium", "prose", key)
            if is_comment and prose_any_on and not lock:
                for m in PROSE_ANY_RE.finditer(line):
                    v = m.group("v").rstrip(".,;")
                    if len(v) < 8 or not value_ok(v, "medium"):
                        continue
                    ok = random_letters(v) or secret_shaped(v) or (
                        classes(v) >= 2 and any(c.isdigit() for c in v) and any(c.isalpha() for c in v)
                        and not identifier_like(v) and not word_like(v) and "." not in v)
                    if ok:
                        add(rel, ls + m.start("v"), ls + m.start("v") + len(v), "medium", "prose_any", "")
            if is_comment and ctok_on and not lock:
                for m in TOKEN_RE.finditer(line):
                    v = m.group(0)
                    if secret_shaped(v) and value_ok(v, "generic"):
                        add(rel, ls + m.start(), ls + m.end(), "generic", "ctok", "")
    return cands


def _kind(key: str, tier: str) -> str:
    k = "".join(key_words(key))
    if "privatekey" in k:
        return "private_key"
    if any(s in k for s in ("pass", "pwd", "passwd")):
        return "password"
    if "apikey" in k or "accesskey" in k:
        return "api_key"
    if "token" in k:
        return "token"
    return "secret"
