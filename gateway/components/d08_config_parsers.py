"""D-08: structure-aware candidates from config-file parsers (standard library only).

Every value is mapped to its exact span in the original text and scored by key semantics (the key path,
e.g. database.password) plus value shape. Formats:

  JSON            hand tokenizer (strings with exact spans, nesting -> key paths), any *.json / JSON-looking file
  line formats    .env, YAML (indent stack -> key path), INI/.cfg/.conf/.properties (sections), TOML,
                  shell export/assignments, Dockerfile ENV/ARG, docker-compose `- KEY=VALUE`, `-e KEY=VALUE`,
                  commented-out assignments (`# password = x`, `;secret_key = x`)
  XML             <key>value</key>, key="value" attributes, <add key="K" value="V"/>
  conn. strings   Server=..;Password=..;  key=value segments inside any value; URL query parameters
  headers         Authorization: Basic|Bearer|Token <value>; curl -u / --user user:pass
  special files   .netrc (password X), .pgpass (host:port:db:user:pass)

Registered components:
  d08_config_parse   generator (params: score_strong 0.85, score_key 0.75, score_shape 0.6, score_host 0.6,
                     shape (true), hosts (false), headers (true), code_requires_quote (true))
  d08_scheme_fix     drop candidates whose value is only an auth scheme word (Basic/Bearer/...), which the
                     starter keyword regex proposes for `Authorization: "Basic <token>"`
"""
from __future__ import annotations

import math
import re
from collections import Counter

from gateway.registry import register

# ------------------------------------------------------------------ key semantics

def _key_tokens(key: str) -> list:
    """camelCase / snake / kebab / dotted -> lowercase tokens."""
    k = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    k = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", k)
    return [t for t in re.split(r"[^A-Za-z0-9]+", k.lower()) if t]


STRONG_TOKENS = {
    "password", "passwd", "pwd", "pass", "passphrase", "passcode", "secret", "secrets", "token", "apikey",
    "credential", "credentials", "creds", "bearer", "salt", "nonce", "pin", "otp", "totp", "privatekey",
    "accesskey", "secretkey", "authtoken", "accesstoken", "refreshtoken", "clientsecret", "signature", "sig",
    "pwd2", "userpassword", "masterkey", "encryptionkey", "signingkey", "apitoken", "sas", "psk", "authkey",
}
STRONG_SUBSTR = ("password", "passwd", "secret", "token", "apikey", "passphrase", "credential", "privatekey")
KEY_TOKENS = {"key", "keys", "auth", "authorization", "seed", "signing", "encryption", "hmac", "session",
              "jwt", "dsn", "connectionstring", "conn", "license", "webhook"}
# key tokens that say the value is NOT a secret even if another token looks like one
NEG_TOKENS = {
    "id", "ids", "uuid", "guid", "kid", "hash", "hashed", "sha", "sha1", "sha256", "sha512", "md5", "digest",
    "checksum", "integrity", "etag", "commit", "rev", "revision", "version", "build", "cursor", "fingerprint",
    "thumbprint", "image", "name", "names", "path", "file", "filename", "dir", "url", "uri", "endpoint", "host",
    "hostname", "type", "mode", "algo", "algorithm", "alg", "env", "header", "length", "len", "ttl", "expiry",
    "expires", "expiration", "rotated", "at", "date", "time", "timeout", "size", "count", "format", "method",
    "policy", "scope", "scopes", "field", "prop", "property", "label", "description", "documentation", "text",
    "title", "message", "msg", "help", "hint", "placeholder", "example", "sample", "public", "pub", "alias",
    "location", "store", "provider", "class", "enabled", "enable", "required", "regex", "pattern", "prefix",
    "suffix", "template", "lookup", "ref", "source", "vault", "mount", "region", "user", "username", "login",
    "email", "owner", "port", "max", "min", "retries", "strategy", "manager", "handler", "factory", "callback",
    "response", "request", "query", "param", "params", "attribute", "attr", "var", "variable", "column",
    "table", "event", "events", "level", "status", "state", "test", "tests", "spec", "docs",
}
NEG_TOKENS |= {"ciphertext", "plaintext", "iv", "nextiv", "tag", "aad", "output", "input", "derive", "encoded", "body",
               "hex", "resolution", "shape", "uid", "href", "reference", "uses", "style", "script", "fields",
               "release", "page", "next", "msg", "md", "result", "expected", "ct", "pt", "sum", "crc", "vector",
               "match", "agent", "tokenizer", "continuation", "pair", "cookie", "cookies"}
# any of these in the key turns a strong / key-like key into a non-secret one
STRONG_NEGATORS = {"page", "next", "continuation", "publishable", "public", "pub", "site", "topology", "vector",
                   "sample", "example", "dummy", "fake", "placeholder", "tokenizer", "tokens", "csrf", "xsrf",
                   "partition", "sort", "foreign", "primary", "cache", "lookup", "idempotency", "max", "min",
                   "length", "expiry", "expires", "lifetime", "ttl", "count", "size"}
PASSWORDISH = {"password", "passwd", "pwd", "pass", "passphrase", "passcode", "pin", "userpassword", "pwd2"}
HOST_TOKENS = {"host", "hostname", "server", "servers", "addr", "address", "endpoint", "domain", "fqdn", "node",
               "nodes", "replica", "primary", "master", "broker", "brokers", "bind", "db"}
PUBLIC_HOST_TOKENS = {"website", "homepage", "home", "mirror", "mirrors", "docs", "public", "cdn", "upstream",
                      "partner", "status", "support", "help", "download", "registry", "repo", "repository",
                      "issuer", "audience", "callback", "redirect"}


def key_class(path: str, key: str) -> str:
    """'strong' | 'key' | 'host' | 'neg' | 'neutral' for a leaf key (path = dotted parents)."""
    toks = _key_tokens(key)
    if not toks:
        return "neutral"
    joined = "".join(toks)
    last = toks[-1]
    neg = [t for t in toks if t in NEG_TOKENS]
    strong = any(t in STRONG_TOKENS for t in toks) or any(s in joined for s in STRONG_SUBSTR)
    if (strong or last in KEY_TOKENS) and any(t in STRONG_NEGATORS for t in toks):
        return "neg"
    if strong:
        # password_file, token_endpoint, secret_name, password_env, token_url, ...: a reference, not the value
        if last in NEG_TOKENS and last not in ("pub",):
            return "neg"
        if any(t in PASSWORDISH for t in toks) or any(x in joined for x in ("password", "passwd", "passphrase")):
            return "strong"
        return "strong_gen"     # token / secret / credential / apikey: machine generated values
    if last in KEY_TOKENS or (len(toks) >= 2 and toks[-2] in ("signing", "encryption", "api", "access", "secret",
                                                               "private", "master", "shared", "app", "client")
                              and last in ("key", "keys")):
        if any(t in ("public", "pub", "foreign", "primary", "sort", "partition", "cache", "lookup") for t in toks):
            return "neg"
        return "key"
    if any(t in PUBLIC_HOST_TOKENS for t in toks):
        return "public_host"
    if any(t in HOST_TOKENS for t in toks) and not any(t in ("port", "timeout", "user", "name") for t in toks):
        return "host"
    if last in NEG_TOKENS or (neg and last in ("value", "val", "data")):
        return "neg"
    # parent path carries the semantics (credentials.value, auth.basic, secrets: [...])
    return "neutral"


# ------------------------------------------------------------------ value shape

PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:<[^>]*>|\$\{.*\}?|\$\(.*|\{\{.*\}\}|%\(.*|%[A-Z_]+%|#\{.*\}|@[A-Z_]+@|x{3,}|\*{3,}|\.{3,}|-+|_+|"
    r"null|nil|none|true|false|yes|no|on|off|undefined|empty|default|required|optional|string|str|int|bool|"
    r"changeme|change[_\-]?me|replace[_\-]?me|todo|tbd|fixme|redacted|hidden|masked|secret|password|token|"
    r"your[_\-].*|my[_\-]?(?:password|secret|token|key).*|example.*|.*example|sample.*|dummy.*|test|testing|"
    r"placeholder.*|insert.*|enter.*|put[_\-].*|<.*|.*>)$")
HASH_PREFIX_RE = re.compile(r"(?i)^(?:sha\d*[:\-]|md5[:\-]|\$2[abxy]\$|\$argon|\$pbkdf2|\$6\$|\$5\$|\$1\$|pbkdf2_|"
                            r"bcrypt|scrypt)")
SNAKE_IDENT_RE = re.compile(r"^[a-z]+(?:[_.][a-z]+)+$")
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
HEADER_NAME_RE = re.compile(r"^[A-Z][a-z]+(?:-[A-Z][a-z]*)+$")
DOTTED_CLASS_RE = re.compile(r"^(?:[a-z_][\w]*\.){2,}[A-Za-z_]\w*$")
HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,62}$", re.I)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
FILE_EXT_RE = re.compile(r"(?i)\.(?:pem|key|crt|cer|der|p12|pfx|jks|json|ya?ml|txt|conf|cfg|ini|xml|sh|py|js|"
                         r"properties|env|log|csv|html|md|png|jpg|gz|tgz|zip|jar|so|dll|exe)$")
WORDY_SECRET_RE = re.compile(r"(?i)^[a-z\-_.]*(?:password|passwd|secret|token|changeit|letmein)[a-z\-_.]*$|"
                             r"(?:^|[-_.])(?:password|passwd|secret|changeit)(?:$|[-_.])")
REF_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]+(?:[-_][A-Za-z0-9]+)+$")     # KAS-ECC-CDH_P-521_C7, DSA-2048, ED448-1-PUBLIC
QUERY_RE = re.compile(r"[?&]([A-Za-z_][\w.\-]*)=([^&\s\"'#<>`]+)")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+][\w.]+)?$")


def shannon(s: str) -> float:
    n = len(s)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def value_rejected(v: str) -> bool:
    """Values that are never the secret itself (references, placeholders, paths, identifiers)."""
    if len(v) < 4 or len(v) > 600 or "\n" in v:
        return True
    if PLACEHOLDER_RE.match(v) or HASH_PREFIX_RE.match(v):
        return True
    if v.startswith(("$", "%", "@", "!", "&", "*")) and not re.search(r"[A-Za-z0-9].*[^A-Za-z0-9_]", v[1:]):
        return True
    if v[0] in "$" and re.match(r"^\$[A-Za-z_{(]", v):       # $VAR, ${VAR}, $(cmd)
        return True
    if "://" in v or v.startswith(("/", "./", "../", "~/", "file:", "classpath:", "env:", "vault:", "arn:")):
        return True
    if FILE_EXT_RE.search(v) and not re.search(r"[^\w./\-]", v):
        return True
    if ENV_NAME_RE.match(v) or HEADER_NAME_RE.match(v) or DOTTED_CLASS_RE.match(v):
        return True
    if SNAKE_IDENT_RE.match(v) and len(v) > 6:
        return True
    if DATE_RE.match(v) or VERSION_RE.match(v):
        return True
    if re.fullmatch(r"[\d.,:\s]+", v) and len(v) < 6:
        return True
    if " " in v.strip() and len(v.split()) > 2:              # prose
        return True
    if WORDY_SECRET_RE.search(v):                            # super-secret-password, my_secret_token
        return True
    if len(v) < 40 and REF_NAME_RE.match(v):
        return True
    return False


def random_looking(v: str) -> bool:
    """Shape-only test for values under a neutral key (renamed key disguises)."""
    if len(v) < 16 or " " in v or re.search(r"[(),\\]|\$[A-Za-z_{]", v) or UUID_RE.match(v) or HOSTNAME_RE.match(v) or IPV4_RE.match(v):
        return False
    if HEX_RE.match(v):
        return len(v) >= 24 and shannon(v) >= 3.0
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    if classes < 2 or not re.search(r"\d", v) and classes < 3:
        return False
    if re.search(r"[a-z]{5,}[_\-][a-z]{5,}", v) and not re.search(r"\d", v):
        return False
    return shannon(v) >= 3.6


def strong_value_ok(v: str) -> bool:
    """Values under a password/secret/token key: almost anything that is not a reference."""
    if value_rejected(v):
        return False
    if HOSTNAME_RE.match(v) and v.count(".") >= 2:         # token_host: api.example.com
        return False
    if re.fullmatch(r"\d+", v) and len(v) < 6:
        return False
    return True


def machine_value_ok(v: str) -> bool:
    """Tokens, API keys, secrets: generated values (length, and digits or mixed case or symbols)."""
    if not strong_value_ok(v) or len(v) < 8 or " " in v:
        return False
    if re.fullmatch(r"[a-z]+", v) or re.fullmatch(r"[A-Z][a-z]+", v):
        return False
    return True


def b64_text(v: str) -> bool:
    """Base64 that decodes to readable text (a MIME type, a JSON header, a path): encoded data, not a key."""
    if len(v) < 12 or not re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", v):
        return False
    try:
        import base64
        raw = base64.b64decode(v.replace("-", "+").replace("_", "/") + "=" * (-len(v) % 4), validate=True)
        t = raw.decode("ascii")
    except Exception:  # noqa: BLE001
        return False
    return len(t) >= 6 and all(32 <= ord(ch) < 127 for ch in t) and bool(re.search(r"[ /;:{}\"=.]", t))


def key_value_ok(v: str) -> bool:
    """Values under a generic *key* key: need some randomness (not a word, not a name)."""
    if value_rejected(v) or HOSTNAME_RE.match(v) or IPV4_RE.match(v) or " " in v:
        return False
    if len(v) < 8:
        return False
    if re.fullmatch(r"[A-Za-z]+", v) and len(v) < 16:
        return False
    if re.fullmatch(r"[a-z][a-z\-]+", v) or re.fullmatch(r"[A-Za-z]+", v):
        return False
    if not HEX_RE.match(v) and sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d")) < 2:
        return False
    return shannon(v) >= 2.8


PRIVATE_IP_RE = re.compile(r"^(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}$")
ANY_PRIVATE_IP_RE = re.compile(r"(?<![\w.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}"
                               r"(?![\w]|\.\d)")
HOSTPORT_RE = re.compile(r"(?<![\w.@/:\-])((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}):\d{2,5}(?![\w.])", re.I)
AWS_PRIVATE_RE = re.compile(r"(?<![\w.\-])[a-z0-9][a-z0-9.\-]*\.(?:rds|cache|redshift|es)\.amazonaws\.com(?![\w.\-])", re.I)
PUBLIC_SUFFIXES = (
    "github.com", "githubusercontent.com", "gitlab.com", "googleapis.com", "google.com", "gstatic.com",
    "microsoft.com", "microsoftonline.com", "windows.net", "azure.com", "amazon.com", "docker.io", "docker.com",
    "npmjs.org", "npmjs.com", "pypi.org", "python.org", "debian.org", "debian.net", "ubuntu.com", "apache.org",
    "maven.org", "slack.com", "stripe.com", "sentry.io", "cloudflare.com", "fastly.net", "akamai.net",
    "example.com", "example.org", "example.net", "localhost", "local", "test", "invalid", "w3.org", "mozilla.org",
    "jsdelivr.net", "unpkg.com", "bitbucket.org", "freedesktop.org", "gnu.org", "kernel.org", "golang.org",
    "readthedocs.io", "herokuapp.com", "twitter.com", "facebook.com", "apple.com", "oracle.com", "redhat.com",
    "quay.io", "gcr.io", "ghcr.io", "k8s.io", "kubernetes.io", "letsencrypt.org", "openssl.org", "salesforce.com",
)


def internal_host(v: str) -> bool:
    v = v.lower().rstrip(".")
    if PRIVATE_IP_RE.match(v):
        return True
    if not HOSTNAME_RE.match(v) or v.count(".") < 1:
        return False
    if v.startswith("www."):
        return False
    if any(v == s or v.endswith("." + s) for s in PUBLIC_SUFFIXES):
        return False
    if re.search(r"\.(?:rds|cache|elb|es|redshift)\.amazonaws\.com$", v) or v.endswith(".internal"):
        return True
    if v.endswith(".amazonaws.com"):
        return False
    tld = v.rsplit(".", 1)[-1]
    if tld in ("py", "js", "json", "yml", "yaml", "txt", "md", "sh", "java", "go", "rb", "php", "conf", "xml",
               "html", "css", "pem", "key", "crt", "log", "cfg", "ini", "toml", "lock", "gz", "zip", "jar", "so",
               "exe", "dll", "png", "jpg", "svg", "ts", "c", "h", "rs", "kt", "properties", "env", "sql", "csv"):
        return False
    return True


# ------------------------------------------------------------------ extractors

CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala",
            ".swift", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".groovy", ".gradle", ".pl", ".lua", ".dart"}


def suffix(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def basename(rel: str) -> str:
    return rel.rsplit("/", 1)[-1].lower()


JSON_TOKEN_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+')


def json_pairs(text: str):
    """Yield (path, key, start, end) for every string value in a JSON(-like) text; start/end = inside quotes."""
    stack = []                     # entries: [kind, key_for_next_value, path]
    pending_key = None
    last_str = None                # (s, e, raw) of the last string token, may become a key
    for m in JSON_TOKEN_RE.finditer(text):
        tok = m.group(0)
        if tok == "{" or tok == "[":
            parent = stack[-1][2] if stack else ""
            k = pending_key if pending_key is not None else ""
            path = f"{parent}.{k}" if parent and k else (k or parent)
            stack.append(["o" if tok == "{" else "a", None, path])
            pending_key, last_str = None, None
        elif tok == "}" or tok == "]":
            if stack:
                stack.pop()
            pending_key, last_str = None, None
        elif tok == ":":
            if last_str is not None:
                pending_key = last_str[2]
            last_str = None
        elif tok == ",":
            pending_key, last_str = None, None
        elif tok[0] == '"':
            if pending_key is not None:
                path = stack[-1][2] if stack else ""
                yield path, pending_key, m.start() + 1, m.end() - 1
                pending_key = None
                last_str = None
            else:
                last_str = (m.start(), m.end(), tok[1:-1])
                if stack and stack[-1][0] == "a":
                    yield stack[-1][2], "", m.start() + 1, m.end() - 1
        else:
            pending_key, last_str = None, None


# key (sep) value on one line. key may be quoted; separators = : := => and whitespace for ENV K V handled apart
PAIR_RE = re.compile(
    r"""(?P<q>["']?)(?P<key>[A-Za-z_@][\w.\-\[\]/]{0,80}?)(?P=q)[^\S\n]*(?P<sep>:=|=>|=|:(?=[^\S\n]|["'{\[]|$)|:(?<=["']:))"""
    r"""[^\S\n]*(?P<val>"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s"'`;,<>(){}\[\]]+)""")
TAG_RE = re.compile(r"<(?P<tag>[A-Za-z_][\w.:\-]*)(?:\s[^<>\n]*)?>(?P<val>[^<>\n]{1,400})</(?P=tag)>")
ADD_KV_RE = re.compile(r"""<\w+[^<>\n]*?\b(?:key|name)\s*=\s*"(?P<key>[^"\n]+)"[^<>\n]*?\bvalue\s*=\s*"(?P<val>[^"\n]*)\"""")
AUTH_HDR_RE = re.compile(r"(?i)\b(?:proxy-)?authorization\b[\"']?[^\S\n]*[:=][^\S\n]*[\"']?(?:basic|bearer|token|digest|"
                         r"ntlm|negotiate|apikey|sso-key|key)[^\S\n]+([A-Za-z0-9+/=._~\-:]{8,})")
BARE_SCHEME_RE = re.compile(r"(?i)(?<![\w])(?:basic|bearer)[^\S\n]+([A-Za-z0-9+/=._~\-]{16,})")
CURL_USER_RE = re.compile(r"(?:^|\s)(?:-u|--user)[^\S\n]+[\"']?([^\s:\"'@]+):([^\s\"']+?)[\"']?(?=\s|$)")
ENV_SPACE_RE = re.compile(r"^[^\S\n]*(?:ENV|ARG)[^\S\n]+([A-Za-z_][\w.\-]*)[^\S\n]+([^\s=][^\n]*?)[^\S\n]*$", re.M)
NETRC_RE = re.compile(r"\bpassword[^\S\n]+(\S+)")
NETRC_LINE_RE = re.compile(r"(?m)^[^\S\n]*(?:#[^\S\n]*)?machine[^\S\n]+\S+(?:[^\S\n]+(?:login|account)[^\S\n]+\S+)*"
                           r"(?:\s+(?:login|account)[^\S\n]+\S+)*\s+password[^\S\n]+(\S+)")
PGPASS_RE = re.compile(r"(?m)^[^\S\n]*(?:(?=[\w.\-]*[A-Za-z])[A-Za-z0-9][\w.\-]*|\*|\[[0-9a-fA-F:]+\]):(?:\d{2,5}|\*):[\w.\-*]+:[\w.\-*@]+:"
                       r"([^\s:#][^\s]*)[^\S\n]*$")
COMMENT_LEAD_RE = re.compile(r"^[^\S\n]*(?:#+|;+|//+|--|\*|<!--|rem\b)?[^\S\n]*(?:-[^\S\n]+)?")
YAML_KEY_RE = re.compile(r"^([^\S\n]*)(?:-[^\S\n]+)?[\"']?([A-Za-z_][\w.\-]*)[\"']?[^\S\n]*:(?:[^\S\n]|$)")
SECTION_RE = re.compile(r"^[^\S\n]*\[\[?([^\]\n]+)\]\]?[^\S\n]*$")


def _strip_quotes(text: str, s: int, e: int):
    if e - s >= 2 and text[s] in "\"'" and text[e - 1] == text[s]:
        return s + 1, e - 1
    return s, e


def _trim_value(text: str, s: int, e: int, sep: str):
    """Trailing punctuation that belongs to the syntax, not the value."""
    while e > s and text[e - 1] in ".\\":
        e -= 1
    return s, e


def line_pairs(text: str, ext: str):
    """Yield (path, key, start, end, quoted) for key/value pairs of line-oriented config formats."""
    yaml_stack = []                # (indent, key)
    section = ""
    pos = 0
    n = len(text)
    yamlish = ext in (".yml", ".yaml")
    while pos < n:
        nl = text.find("\n", pos)
        if nl < 0:
            nl = n
        line = text[pos:nl]
        if line.strip():
            sm = SECTION_RE.match(line)
            if sm and not yamlish:
                section = sm.group(1).strip()
            ym = YAML_KEY_RE.match(line)
            if ym:
                ind = len(ym.group(1))
                while yaml_stack and yaml_stack[-1][0] >= ind:
                    yaml_stack.pop()
                rest = line[ym.end():].strip()
                if not rest or rest in ("|", ">", "|-", ">-"):
                    yaml_stack.append((ind, ym.group(2)))
            else:
                ind = len(line) - len(line.lstrip())
                if yamlish and not line.lstrip().startswith(("-", "#")):
                    while yaml_stack and yaml_stack[-1][0] >= ind:
                        yaml_stack.pop()
            parent = ".".join(k for _, k in yaml_stack) if yamlish else section
            if len(line) <= 4000:
                for m in PAIR_RE.finditer(line):
                    key = m.group("key")
                    s, e = pos + m.start("val"), pos + m.end("val")
                    quoted = text[s] in "\"'"
                    s, e = _strip_quotes(text, s, e)
                    pre = line[m.start() - 1] if m.start() > 0 else ""
                    if pre in "?&" and not quoted:          # URL query parameter: stop at the next &
                        amp = text.find("&", s, e)
                        if amp >= 0:
                            e = amp
                    s, e = _trim_value(text, s, e, m.group("sep"))
                    if e > s:
                        yield parent, key, s, e, quoted
                for m in TAG_RE.finditer(line):
                    s, e = pos + m.start("val"), pos + m.end("val")
                    yield parent, m.group("tag"), s, e, True
                for m in ADD_KV_RE.finditer(line):
                    s, e = pos + m.start("val"), pos + m.end("val")
                    yield parent, m.group("key"), s, e, True
        pos = nl + 1
    for m in ENV_SPACE_RE.finditer(text):           # Dockerfile ENV KEY value
        if "=" in m.group(2).split()[0]:
            continue
        s, e = _strip_quotes(text, m.start(2), m.end(2))
        yield "", m.group(1), s, e, text[m.start(2)] in "\"'"


@register("d08_config_parse")
def d08_config_parse(ctx, cands, params):
    s_strong = float(params.get("score_strong", 0.85))
    s_key = float(params.get("score_key", 0.75))
    s_shape = float(params.get("score_shape", 0.6))
    s_host = float(params.get("score_host", 0.6))
    s_hdr = float(params.get("score_header", 0.85))
    use_shape = bool(params.get("shape", True))
    use_hosts = bool(params.get("hosts", False))
    use_headers = bool(params.get("headers", True))
    need_quote = bool(params.get("code_requires_quote", True))
    use_ips = bool(params.get("private_ips", False))
    max_repeat = int(params.get("shape_max_repeat", 0))     # 0 = off; else a neutral key seen > N times is data
    max_chars = int(params.get("max_chars", 3_000_000))
    for rel, text in ctx.files.items():
        if len(text) > max_chars:
            continue
        ext = suffix(rel)
        base = basename(rel)
        in_code = ext in CODE_EXT
        seen = set()
        shape_hits = []                                  # (s, e, key, path, how) of neutral-key shape candidates

        def emit(s, e, kind, score, key, path, how):
            if (s, e) in seen or e <= s:
                return
            seen.add((s, e))
            cands.append(ctx.candidate(rel, s, e, kind=kind, score=score, source="d08_config_parse",
                                       features={"key": key[:60], "path": path[:120], "d08": how}))

        def judge(path, key, s, e, quoted, how):
            v = text[s:e]
            if in_code and need_quote and not quoted:
                return
            kc = key_class(path, key)
            if kc == "strong":
                if strong_value_ok(v):
                    emit(s, e, _kind_for(key), s_strong, key, path, how)
            elif kc == "strong_gen":
                if machine_value_ok(v):
                    emit(s, e, _kind_for(key), s_strong, key, path, how)
            elif kc == "key":
                if key_value_ok(v):
                    emit(s, e, "secret", s_key, key, path, how)
            elif kc == "host" and (HOSTNAME_RE.match(v) or IPV4_RE.match(v)):
                if use_hosts and internal_host(v):
                    emit(s, e, "internal_ip" if IPV4_RE.match(v) else "internal_host", s_host, key, path, how)
            elif kc == "public_host" and (HOSTNAME_RE.match(v) or IPV4_RE.match(v)):
                return
            elif kc == "neutral" or (kc in ("host", "public_host") and len(_key_tokens(key)) >= 2
                                     and not any(t in NEG_TOKENS for t in _key_tokens(key))):
                if use_shape and len(key) >= 3 and random_looking(v) and not value_rejected(v) and not b64_text(v):
                    shape_hits.append((s, e, key, path, how))

        is_json = ext in (".json", ".jsonc", ".ipynb") or base in ("config.json", ".dockercfg") or \
            (ext in ("", ".txt", ".example", ".dist", ".tmpl", ".template") and text.lstrip()[:1] in "{[")
        if is_json and in_code is False:
            for path, key, s, e in json_pairs(text):
                if key:
                    judge(path, key, s, e, True, "json")
        if not is_json or ext not in (".json",):
            for path, key, s, e, quoted in line_pairs(text, ext):
                judge(path, key, s, e, quoted, "line")
        if use_hosts and not in_code:
            for m in HOSTPORT_RE.finditer(text):
                if internal_host(m.group(1)) and m.group(1).count(".") >= 1:
                    emit(m.start(1), m.end(1), "internal_host", s_host, "host:port", "", "hostport")
            if "amazonaws.com" in text:
                for m in AWS_PRIVATE_RE.finditer(text):
                    emit(m.start(), m.end(), "internal_host", s_host, "aws", "", "aws")
        if use_ips and not in_code:
            for m in ANY_PRIVATE_IP_RE.finditer(text):
                emit(m.start(), m.end(), "internal_ip", s_host, "ip", "", "ip")
        if "?" in text:
            for m in QUERY_RE.finditer(text):
                judge("", m.group(1), m.start(2), m.end(2), True, "query")
        if shape_hits:
            per_key = Counter(h[2] for h in shape_hits)
            for s, e, key, path, how in shape_hits:
                if max_repeat and per_key[key] > max_repeat:
                    continue
                emit(s, e, "secret", s_shape, key, path, how)
        if use_headers:
            for m in AUTH_HDR_RE.finditer(text):
                v = m.group(1)
                if not value_rejected(v):
                    emit(m.start(1), m.end(1), "token", s_hdr, "authorization", "", "header")
            for m in BARE_SCHEME_RE.finditer(text):
                v = m.group(1)
                if not value_rejected(v) and random_looking(v):
                    emit(m.start(1), m.end(1), "token", s_hdr, "authorization", "", "header")
            if not in_code or True:
                for m in CURL_USER_RE.finditer(text):
                    v = m.group(2)
                    if strong_value_ok(v) and not v.startswith("$"):
                        emit(m.start(2), m.end(2), "password", s_hdr, "curl-user", "", "curl")
        if base in (".netrc", "_netrc", "netrc") or "machine " in text:
            for m in NETRC_LINE_RE.finditer(text):         # machine h login u password p (one line or several)
                if strong_value_ok(m.group(1)):
                    emit(m.start(1), m.end(1), "password", s_strong, "password", "netrc", "netrc")
            if base in (".netrc", "_netrc", "netrc"):
                for m in NETRC_RE.finditer(text):
                    if strong_value_ok(m.group(1)):
                        emit(m.start(1), m.end(1), "password", s_strong, "password", "netrc", "netrc")
        if not in_code and ":" in text:                    # .pgpass lines: host:port:db:user:password
            for m in PGPASS_RE.finditer(text):
                if strong_value_ok(m.group(1)):
                    emit(m.start(1), m.end(1), "password", s_strong, "password", "pgpass", "pgpass")
    return cands


def _kind_for(key: str) -> str:
    k = key.lower()
    if "pass" in k or "pwd" in k:
        return "password"
    if "token" in k or "auth" in k:
        return "token"
    if "private" in k:
        return "private_key"
    if "api" in k or "access" in k:
        return "api_key"
    return "secret"


SCHEME_WORDS = {"basic", "bearer", "token", "digest", "ntlm", "negotiate"}


@register("d08_scheme_fix")
def d08_scheme_fix(ctx, cands, params):
    """Drop candidates that are only an HTTP auth scheme word (the token after it is the secret)."""
    return [c for c in cands if c.value.strip("\"' ").lower() not in SCHEME_WORDS]
