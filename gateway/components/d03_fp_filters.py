"""D-03: hand-written false-positive filters for generic candidates (entropy / keyword_assign / url_credentials).

Filter classes (all hand-written):
  - context: dates in expiry fields, error codes, shell variables, algorithm names, type hints,
    secret NAMES and paths, registry paths, variable names, version strings, dummy test credentials
  - value shape: sequential strings, UUIDs, templated values (<x> {{x}} ${x} $x %(x)s),
    indirect references (get_secret(...), env lookups, attribute paths), lock files
  - value similar to its key (password: password, token = TOKEN)
  - Meli et al. (NDSS'19) word filter (dictionary word >= 5 letters, generic candidates only) and
    pattern filter (runs like ABCD, 1234, XXXX)
  - repeated / sequential chars, scaled by length

Component:
  d03_fp_filters   for every undecided candidate whose sources are all in `apply_to`, compute the list of
                   matching FP reasons; if any enabled reason matches, set decision "keep" (or drop / demote).
                   Candidates from protected sources (known_tokens, pem_body) are never touched.

params:
  apply_to   sources the filter may judge (default entropy, keyword_assign, url_credentials)
  protect    sources that make a candidate untouchable (default known_tokens, pem_body)
  disable    list of reason names to switch off
  only       if given, only these reason names are active
  action     "keep" (default) | "drop" | "demote" (score *= demote_factor)
  demote_factor (0.4)
"""
from __future__ import annotations

import re

from gateway.registry import register

# ------------------------------------------------------------------ word material (hand-written)

# Common words (>= 5 letters) of code, config and English prose. Meli et al.'s idea: a *generic*
# high-entropy candidate that contains a real word is almost never a random secret.
WORDS5 = set("""
about above access accept account action active adapter added address admin after again agent alert
alias align allow alpha already always amazon analytics anchor android angular annotation answer apache
append apple application apply archive argument array arrow article artifact asset assert assign async
attach attempt attribute audio audit author authority automatic avatar available await azure
backend backup badge balance banner barrier based basic batch before begin behavior below bench beta
between binary binding black blank block blobs board bodies border bottom bound branch bridge broker
brown browser bucket buffer build builder bundle button bytes cache calendar callback camera cancel
canvas capture carousel catalog category center chain change channel chapter character chart check
checkbox checksum child children choice chrome chunk class clean clear click client clipboard clock
clone close cloud cluster code column combine command comment commit common company compare compile
complete component compose compute concat condition config configure confirm connect connection console
constant consumer contact container content context continue contract control controller convert cookie
copyright core count counter country cover crash create created credential criteria cross crypto
current cursor custom customer daemon dashboard database dataset debug decimal declare decode decrypt
default define delay delete delta deploy deployment depth describe description design desktop detail
detect device dialog digest direct directory disable discard display distance document domain double
download draft drawer driver dropdown duration dynamic eager early editor effect element email embed
empty enable encode encoding encrypt endpoint engine entity entries entry environment equal error escape
event example exception exchange execute exists expand expect expire expired explore export express
extend extension external extra facebook factory failed failure false feature fetch field figure filter
final finally first fixed flags flash float floor flush focus folder follow footer force format forward
frame framework friend front function gateway general generate generic github global google graph
green group guard handle handler hardware header health height hello helper hidden history holder
hooks horizontal hosts hover https icons ident identity image implement import include income index
indicator info inherit initial inline inner input insert inside install instance integer integration
interface internal interval invalid invoice issue items javascript jquery json keyboard label language
large layer layout leader learn length level library license light limit linear links linux listen
listener little loader local locale location logger login logout lookup lower machine mail main manage
manager manifest mapping margin marker master match matrix maximum media member memory menu merge message
metadata method metric middle middleware migration minimum mirror missing mobile modal model module
monitor month mount mouse multi mutation native navigation network never node normal notice notification
number object observer offset online option order origin other outer output owner package padding
pages panel param parameter parent parse parser partial partner party passport password patch pattern
payload payment pending people period permission person phone picker pixel place placeholder plain
platform player plugin pointer policy popup portal position power prefix prepare preview previous price
primary print priority private process produce product profile program progress project promise prompt
property protect protocol provider proxy public publish query queue quick radio random range react
reader readme ready reason receive record redirect reduce refresh region register registry release
reload remote remove render repeat replace reply report repository request require reset resolve
resource response result return review right robot route router rules runner runtime sample scale
schema scope screen script scroll search second secret section secure security select selector sender
serial series server service session setting settings setup shadow shape share shell short should
signal signature simple single slide small socket source space special split stack stage standard start
state static status storage store stream string strong struct style subject submit success summary
support switch symbol table target template terminal testing text theme thread through ticket timeout
timer title toggle token toolbar tools total trace track transaction transform translate travel
trigger trust tuple twitter type update upload upper usage user username utils valid validate value
values variable vector verify version vertical video view virtual visible visitor volume wallet
warning watch webhook weight while white widget width window windows worker wrapper write writer
yellow
""".split())

# no-vowel / odd abbreviations that still read as identifier parts
ABBREV = set("""
http https html xml json yaml yml sql db pwd psw cfg ctx msg src dst cmd pkg lib tmp std str len num srv
svc mgr ns tls ssl ssh jwt rsa dsa gpg pgp crt pem sha md5 hmac aes des rgb rgba png jpg jpeg svg gif css
js ts py rb php api url uri uuid id ids env dev prd qa uat ci cd npm pnpm gcc clr cnt btn nav img lbl txt
rpc grpc tcp udp ip dns cdn vpc kms iam sts sns sqs ecs eks ecr rds k8s gcp gke aks acr arn dynamo
""".split())

DUMMY = set("""
password passwd pass passw0rd p4ssword secret secrets token apikey api_key changeme changeit change_me
test testing tester dummy fake example examples sample samples foo bar baz qux foobar foo_bar qwerty
letmein admin administrator root guest default mypassword yourpassword mysecret yoursecret mytoken
yourtoken placeholder redacted hidden removed none null nil undefined empty todo fixme insert replace
enter xxx xxxx xxxxx xxxxxx xxxxxxxx abc abcd abcdef abc123 123456 12345678 1234567890 password1
password123 secret123 test123 testpass testpassword testtoken testsecret notasecret not_a_secret
nosecret your_password your_token your_secret your_api_key secretkey secret_key mykey yourkey demo
""".split())

TYPE_NAMES = set("""
str string int integer bool boolean bytes byte number any object text char character secretstr secretbytes
optional list dict map none void float double long uuid date datetime array record tuple unknown never
""".split())

ALGOS = set("""
aes des 3des tripledes rsa dsa ecdsa ecdh ed25519 ed448 x25519 x448 hmac sha sha1 sha2 sha3 sha224 sha256
sha384 sha512 md4 md5 hs256 hs384 hs512 rs256 rs384 rs512 es256 es384 es512 ps256 ps384 ps512 eddsa
pbkdf2 bcrypt scrypt argon2 argon2id argon2i chacha20 poly1305 gcm cbc ctr ecb cfb ofb ccm oaep pss
pkcs1 pkcs5 pkcs7 pkcs8 pkcs12 secp256k1 secp256r1 secp384r1 prime256v1 p256 p384 p521 blake2b blake2s
tls ssl dhe ecdhe dss psk srp rc4 rc2 camellia aria seed export anon idea sm4 ccm8 kx au enc mac
with and none nopadding pkcs5padding pkcs7padding padding hmacsha1 hmacsha256 hmacsha512 aesgcm aescbc
""".split())

# key (identifier) endings that name / describe a secret instead of holding it
KEY_META_SUFFIX = re.compile(
    r"(?i)(?:name|names|file|filename|files|path|paths|dir|directory|folder|url|uri|urls|endpoint|type|types|"
    r"length|len|size|min|max|minlength|maxlength|field|fields|env|var|variable|header|prefix|suffix|policy|mode|"
    r"method|format|algorithm|algo|alg|location|label|ttl|expiry|expires|expiresat|expiresin|expiration|"
    r"timeout|duration|lifetime|age|version|provider|store|storage|class|regex|pattern|template|hint|help|"
    r"description|desc|message|msg|error|title|text|required|enabled|enable|rotation|count|ref|reference|"
    r"secretref|keyref|selector|mount|volume|config|configmap|schema|scope|scopes|placeholder|id_field)$")

KEY_NOT_SECRET = re.compile(r"(?i)^(?:author\w*|authority\w*|authori[sz]\w*|authenticat\w*|auth_?(?:type|method|mode|"
                            r"url|uri|endpoint|provider|scheme|header|server|domain|realm|plugin|backend|source|"
                            r"strategy|flow|enabled|required|required)|tokenizer\w*|passthrough\w*|password_?"
                            r"(?:reset|policy|hash|hasher|hashers|validators?|strength|complexity|rules?|"
                            r"history|changed|expired?|confirm\w*|field|input|label|prompt|visible))$")

# ------------------------------------------------------------------ regexes

UUID_KEY = re.compile(r"(?i)(?:u?uid|guid|(?:^|[_\-.])id|Id|request|trace|correlation|tenant|subscription)$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
VERSION_RE = re.compile(r"^[vV]?\d+(?:\.\d+){1,3}(?:[-+._][0-9A-Za-z.\-]+)?$")
DATE_RE = re.compile(r"^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[T _]\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
                     r"|^\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}$|^\d{8}T?\d{0,6}Z?$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
HASH_LEN = {32, 40, 56, 64, 96, 128}
HASH_CTX = re.compile(r"(?i)\b(?:integrity|checksum|check_sum|sha\d*|md5|hash|digest|commit|revision|rev|etag|"
                      r"fingerprint|resolved|shasum|sum|crc32|blake2b?)\b|sha\d+-|\bh1:|@sha256:")
LOCK_FILES = re.compile(r"(?i)(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml|go\.sum|"
                        r"cargo\.lock|poetry\.lock|pipfile\.lock|composer\.lock|gemfile\.lock|podfile\.lock|"
                        r"pubspec\.lock|mix\.lock|flake\.lock|packages\.lock\.json|gradle\.lockfile|[\w.-]+\.lock)$")
TEMPLATE_VALUE = re.compile(r"^(?:<[^<>]*>|\$\{[^{}]*\}|\$\([^()]*\)|\{\{.*\}\}|\{%.*%\}|%\([^)]*\)[sdr]?|%[sdr]|"
                            r"\$[A-Za-z_][\w.]*|#\{[^}]*\}|@[A-Za-z_]\w*@|__[A-Z0-9_]+__|\{[A-Za-z_][\w.]*\}|"
                            r"\[[A-Z_]+\]|%[A-Za-z_]\w*%)$")
TEMPLATE_BEFORE = re.compile(r"(?:\$\{|\{\{\s*|\$\(|%\(|#\{|<|\$|@|\{|\[)$")
TEMPLATE_AFTER = re.compile(r"^(?:\}|\s*\}\}|\)|>|@|\]|\.\w)")
INDIRECT = re.compile(r"(?i)(?:getenv|environ|process\.env|env\[|env\.|ENV\[|System\.getenv|get_?secret|getsecret|"
                      r"secretmanager|keyvault|vault\.|valueFrom|secretKeyRef|fromSecret|secrets\.|settings\.|"
                      r"config\.|conf\.|params\.|options\.|opts\.|args\.|self\.|this\.|request\.|req\.)")
DATA_URI = re.compile(r"data:[\w/+.-]+;base64,")
PATHLIKE = re.compile(r"^(?:~?/|\.{1,2}/|[A-Za-z]:\\|[\w.-]+/)[\w./\\@:+-]*$")
FILE_EXT = re.compile(r"(?i)\.(?:pem|key|crt|cer|der|p12|pfx|jks|keystore|json|ya?ml|txt|env|cfg|conf|ini|xml|"
                      r"properties|toml|js|ts|py|rb|go|java|sh|html?|css|png|jpe?g|gif|svg|md|log|csv|db|sqlite|"
                      r"pub|gpg|asc|lock|zip|gz|tar|so|dll|exe|bin)$")
URL_VALUE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
SHELL_LINE = re.compile(r"^\s*(?:\$\s+|#\s*\$\s+)?(?:kubectl|docker|helm|curl|wget|aws|gcloud|az|gh|git|npm|"
                        r"yarn|pip|openssl|ssh-keygen|export|set|echo|vault|terraform)\b")
KEY_BEFORE = re.compile(r"([A-Za-z_@$][\w.\-$]*)[\"'\]]?\s*(?::=|=>|==|[:=]|\s=)\s*[\"'`]?\s*$")
XML_KEY_BEFORE = re.compile(r"<([A-Za-z_][\w.\-:]*)[^<>]*>\s*$")
TYPE_AFTER = re.compile(r"^\s*(?:[,)=|\]\[;]|$)")
CAMEL_SPLIT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
SEPARATORS = re.compile(r"[_\-./:@\\]+")
KEYWORD_CORE = re.compile(r"(?i)(password|passwd|pwd|pass|secret|token|api_?key|apikey|auth|credential|"
                          r"private_?key|access_?key|client_?secret|salt|nonce|key)")

INNER_KV = re.compile(r"^([A-Za-z_][\w.\-]*)=([^=].*)$")
GENERIC_META_KEY = re.compile(r"(?:id|ids|ref|sha|sha1|sha256|hash|tree|parent|commit|etag|digest|checksum|url|uri|"
                              r"href|path|name|file|filename|src|link|icon|image|avatar|title|slug|version|date|time|"
                              r"type|guid|uuid)$")
SECRETISH_KEY = re.compile(r"(?i)pass|pwd|secret|token|api_?key|auth|credential|private|access_?key|salt|nonce|"
                           r"session|cookie|csrf|xsrf|sid|signature|bearer|key$")
EXAMPLE_TOKEN = re.compile(r"(?:EXAMPLE|example)(?:KEY|key)?$|^(?:AKIA|ASIA)[A-Z0-9]*EXAMPLE")
HOST_LABEL = re.compile(r"[a-z0-9][a-z0-9\-]*")
HOSTNAME = re.compile(r"(?i)[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?)+")
INTERNAL_LABELS = {"int", "corp", "lan", "local", "localdomain", "intra", "intranet", "priv", "private", "svc",
                   "cluster", "prod", "production", "staging", "stage", "stg", "dev", "qa", "uat", "test", "db",
                   "cache", "rds", "vpc", "ec2", "compute", "home", "office", "infra", "ops"}
INTERNAL_WORDS = ("internal", "intranet", "corp", "replica", "primary", "-db", "db-", "cache", "staging", "-prod",
                  "prod-", "cluster")
CRED_KEY = re.compile(r"(?i)pass|pwd|secret|token|api_?key|auth|credential|private|access|salt|nonce|session|"
                      r"cookie|csrf|sid|bearer|key|phrase|code|pin|material|login|unlock|seal|sign|cert|cred")
PUBLIC_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9 ]*PUBLIC KEY|CERTIFICATE|X509 CRL|CERTIFICATE REQUEST|NEW CERTIFICATE"
                        r" REQUEST|PGP SIGNATURE|PGP PUBLIC KEY BLOCK|PGP MESSAGE|SIGNATURE|SSH2 PUBLIC KEY)-----")
B64ISH = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
B64_DUMMY_WORDS = re.compile(r"(?i)fake|dummy|example|sample|changeme|placeholder|foo|test")
DUMMY_DIGITS = re.compile(r"(?:foo|bar|baz|qux|test|dummy|fake|example|sample|secret|password|pass|token|key|abc|xyz|"
                          r"qwerty|admin|user|demo)\d{0,4}")
VOWELS = set("aeiouy")
MAX_VALUE = 400          # longer candidates (blobs, minified code) are not judged
KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")


# ------------------------------------------------------------------ helpers

def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def wordlike(tok: str) -> bool:
    """Hand-set English-likeness of one lower-case alpha token."""
    t = tok.lower()
    if t in ABBREV or t in WORDS5:
        return True
    n = len(t)
    if n <= 3:
        return True                          # explicit short parts (nss, ca, db) read as abbreviations
    v = sum(ch in VOWELS for ch in t)
    if not 0.2 <= v / n <= 0.75:
        return False
    run = best = 0
    for ch in t:
        run = 0 if ch in VOWELS else run + 1
        best = max(best, run)
    if best > 4:
        return False
    vrun = best = 0
    for ch in t:
        vrun = vrun + 1 if ch in VOWELS else 0
        best = max(best, vrun)
    return best <= 3


def identifier_like(v: str) -> bool:
    """Variable / constant / class / dotted / kebab names: every part reads as a word or abbreviation."""
    if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_.\-/:$]*", v):
        return False
    if len(re.findall(r"[A-Za-z]\d+(?=[A-Za-z])", v)) >= 2:
        return False
    parts = CAMEL_SPLIT.findall(v)
    alpha = [p for p in parts if p.isalpha()]
    digits = sum(len(p) for p in parts if p.isdigit())
    if not alpha or digits > 4 or digits * 4 > len(v):
        return False
    singles = sum(1 for p in alpha if len(p) == 1)
    if singles > max(1, len(alpha) // 4):
        return False
    long_chars = sum(len(p) for p in alpha if len(p) >= 3)
    if long_chars * 2 < sum(len(p) for p in alpha):
        return False
    return all(wordlike(p) for p in alpha if len(p) >= 2)


WORD_MAX = max(len(w) for w in WORDS5)


WORD_COVER_DEN = 20      # a word must cover >= 1/20 of the letters (measured: almost every real secret has none)


def word_cover(v: str) -> int:
    """Chars of v covered by dictionary words (>= 5 letters), greedy longest match from the left."""
    low = v.lower()
    cov = 0
    for m in re.finditer(r"[a-z]{5,}", low):
        seg = m.group(0)
        i = 0
        while i <= len(seg) - 5:
            for j in range(min(len(seg), i + WORD_MAX), i + 4, -1):
                if seg[i:j] in WORDS5:
                    cov += j - i
                    i = j
                    break
            else:
                i += 1
    return cov


def contains_word5(v: str) -> bool:
    """Meli et al.'s word filter (generic candidates only): a dictionary word of >= 5 letters that covers at
    least 1/WORD_COVER_DEN of the letters. Measured on open: raising the share to 1/2 saved ~20 secrets per
    10 repos but gave back ~9000 decoy / collateral hits, so the filter stays close to the original."""
    letters = sum(ch.isalpha() for ch in v)
    return letters > 0 and word_cover(v) * WORD_COVER_DEN >= letters


def pattern_cover(v: str, keyboard: bool) -> int:
    """Chars covered by 4-char windows that are repeated (aaaa), sequential (abcd, 4321) or keyboard (qwer)."""
    low = v.lower()
    covered = [False] * len(v)
    for i in range(len(v) - 3):
        w = low[i:i + 4]
        d = [ord(w[k + 1]) - ord(w[k]) for k in range(3)]
        if (w[0] == w[1] == w[2] == w[3]
                or ((d == [1, 1, 1] or d == [-1, -1, -1]) and (w.isalpha() or w.isdigit()))
                or (keyboard and any(w in row or w[::-1] in row for row in KEYBOARD_ROWS))):
            for k in range(i, i + 4):
                covered[k] = True
    return sum(covered)


def seq_repeat(v: str) -> bool:
    """Repeated / sequential value pattern scaled by length: the pattern windows must cover a large share of the
    value (a random 64-char key contains a stray 'dfgh' or '1234' by chance; 'abcd1234xxxx' is mostly pattern)."""
    if len(v) < 6:
        return False
    if len(set(v.lower())) <= 3:
        return True                         # very low variety: xxxxxx, abababab, 000000
    return pattern_cover(v, keyboard=len(v) <= 16) * 2 >= len(v)


def algorithm_name(v: str) -> bool:
    parts = [p for p in re.split(r"[-_/\s.]+", v.lower()) if p]
    if not parts:
        return False
    ok = 0
    for p in parts:
        if p in ALGOS or p.isdigit() or re.fullmatch(r"(?:aes|sha|rsa|hs|rs|es|ps|ecdsa|hmacsha|hmac)\d+", p):
            ok += 1
        else:
            return False
    return ok > 0 and not all(p.isdigit() for p in parts)


# ------------------------------------------------------------------ the reasons

def fp_reasons(ctx, c, first_only: bool = False, active=None) -> list:
    """All FP reasons that match candidate c (order = cheap first)."""
    out = []

    def hit(name):
        if active is None or name in active:
            out.append(name)
            return first_only
        return False

    v = c.value
    if len(v) > MAX_VALUE:
        return out
    text = ctx.files[c.file]
    ls, le = ctx.line_bounds(c.file, c.start)
    # bounded windows: minified lines can be 100k+ chars and the anchored regexes below are not linear
    line = text[max(ls, c.start - 160):min(le, c.end + 160)]
    line_head = text[ls:min(le, ls + 80)]
    before = text[max(ls, c.start - 120):c.start]
    after = text[c.end:min(le, c.end + 40)]
    srcs = set(c.sources)
    generic = srcs <= {"entropy"}
    low = v.lower()

    m = KEY_BEFORE.search(before)
    key = m.group(1) if m else ""
    if not key:
        mx = XML_KEY_BEFORE.search(before)
        key = mx.group(1) if mx else ""
    if generic:
        # the entropy charset includes '=': `ref=72f8...`, `QUEUE_PASS=dHJv...` -> judge key and value apart
        mi = INNER_KV.match(v)
        if mi:
            key, v = mi.group(1), mi.group(2)
            low = v.lower()
            if CRED_KEY.search(key):
                generic = False
    keyn = _norm(key.rsplit(".", 1)[-1]) if key else ""

    # --- guard: a label of an internal-looking host name (payments-cache-01.int.example-internal.net) is
    #     sensitive infrastructure, not a variable name: no FP reason may drop it
    if HOST_LABEL.fullmatch(c.value) and _internal_host(text, c.start, c.end, ls, le):
        return out
    # --- file level
    if LOCK_FILES.search(c.file) and generic and hit("lockfile"):
        return out
    # --- generic token under a key that names an id / reference / hash / link (gravatar_id, ref=, node_id)
    if generic and key and GENERIC_META_KEY.search(_norm(key)) and not SECRETISH_KEY.search(key) \
            and hit("generic_key"):
        return out
    # --- generic (no credential key) pure hex / pure numbers: commit SHAs, etags, build ids, checksums, ports
    #     only key-less: renamed credential keys (entry_phrase=<hex>) must keep their value
    if generic and not key and (HEX_RE.match(v) or v.isdigit()) and hit("generic_hex"):
        return out
    # --- public material: certificate / public key / signature bodies (not private keys)
    if generic and _public_material(text, c.start) and hit("public_material"):
        return out
    # --- templates / shell variables
    if (TEMPLATE_VALUE.match(v) or (TEMPLATE_BEFORE.search(before) and TEMPLATE_AFTER.match(after))
            or before.endswith("$") or v.startswith("$")) and hit("template"):
        return out
    # --- UUID
    if UUID_RE.match(v) and key and UUID_KEY.search(key) and not SECRETISH_KEY.search(key) and hit("uuid"):
        return out
    # --- versions and dates (expiry fields)
    if (VERSION_RE.match(v) or DATE_RE.match(v)) and hit("version_date"):
        return out
    # --- hashes in hash context
    if HEX_RE.match(v) and len(v) in HASH_LEN and HASH_CTX.search(before[-40:]) \
            and not SECRETISH_KEY.search(key or before[-40:]) and hit("hash_ctx"):
        return out
    if (low.startswith(("sha1-", "sha256-", "sha384-", "sha512-")) or DATA_URI.search(before)) and hit("hash_ctx"):
        return out
    # --- dummy / test credentials
    core = re.sub(r"[^a-z0-9_]", "", low)
    if (low in DUMMY or core in DUMMY or DUMMY_DIGITS.fullmatch(core) or re.fullmatch(r"(?:my|your|the|some|test|dummy|fake|example|sample)"
                                                      r"[_\-]?(?:\w+[_\-])?(?:password|passwd|pass|secret|"
                                                      r"token|key|api[_\-]?key|pwd)s?(?:[_\-]?here)?\d{0,3}", low)
            or re.search(r"(?i)^(?:replace|insert|enter|put|add|change|set)[_\-]?(?:me|your|the|this|here)", v)) \
            and hit("dummy"):
        return out
    if generic and B64ISH.fullmatch(v) and len(v) % 4 == 0 and _b64_dummy(v) and hit("b64_dummy"):
        return out
    # --- type hints (password: str)
    if low.strip("[]?") in TYPE_NAMES and TYPE_AFTER.match(after) and hit("type_hint"):
        return out
    # --- algorithm names (AES-256-GCM, HS256)
    if algorithm_name(v) and hit("algorithm"):
        return out
    # --- value similar to its key
    vn = _norm(v)
    if key and vn and len(vn) >= 3:
        kn_full = _norm(key)
        kw = KEYWORD_CORE.search(key)
        kwn = _norm(kw.group(1)) if kw else ""
        if (vn == kn_full or vn == keyn or (len(keyn) >= 4 and (keyn in vn or vn in keyn) and identifier_like(v))
                or (kwn and len(kwn) >= 4 and vn.startswith(kwn) and identifier_like(v))) and hit("key_similar"):
            return out
    # --- key names a secret instead of holding it (secret NAMES, paths, metadata)
    if key and (KEY_META_SUFFIX.search(_norm(key)) or KEY_NOT_SECRET.match(key.rsplit(".", 1)[-1])) \
            and not generic and hit("key_meta"):
        return out
    # --- indirect references (get_secret(...), process.env.X, config.password)
    if (INDIRECT.search(v) or INDIRECT.search(before[-24:] if not key else "")) and identifier_like(
            re.sub(r"[\[\]'\"()]", "", v) or "x") and hit("indirect"):
        return out
    # --- paths, file names, registry paths, URLs
    if (PATHLIKE.match(v) and ("/" in v or "\\" in v) and _path_wordlike(v)) and hit("path"):
        return out
    if FILE_EXT.search(v) and identifier_like(re.sub(r"\.[A-Za-z0-9]+$", "", v) or "x") and hit("path"):
        return out
    if URL_VALUE.match(v) and "@" not in v and hit("url"):
        return out
    # --- variable names / error codes / class names (keyword values: only clear code shapes; never the
    #     password of a URL; passphrases like word-word-word12 stay secrets)
    if "url_credentials" not in srcs and identifier_like(v) and (generic or code_shape(v))             and not (key and CRED_KEY.search(key) and DOTTED_PHRASE.fullmatch(v)) and hit("identifier"):
        return out
    # --- sequential / repeated runs (Meli et al. pattern filter, scaled by length)
    if seq_repeat(v) and hit("seq_repeat"):
        return out
    # --- Meli word filter: generic candidates only
    if generic and contains_word5(v) and hit("word5"):
        return out
    # --- shell command lines: flag values that are variables or names
    if SHELL_LINE.match(line_head) and (v.startswith("-") or (generic and identifier_like(v))) and hit("shell"):
        return out
    return out


def _internal_host(text: str, s: int, e: int, ls: int, le: int) -> bool:
    a, b = s, e
    while a > max(ls, s - 120) and (text[a - 1].isalnum() or text[a - 1] in ".-"):
        a -= 1
    while b < min(le, e + 160) and (text[b].isalnum() or text[b] in ".-"):
        b += 1
    host = text[a:b].strip(".-")
    if host.count(".") < 2 or not HOSTNAME.fullmatch(host):
        return False
    labels = host.lower().split(".")
    if not labels[-1].isalpha():
        return False
    return any(lab in INTERNAL_LABELS or any(w in lab for w in INTERNAL_WORDS) for lab in labels) \
        or any(re.search(r"[a-z]-?\d{1,3}$", lab) for lab in labels[:-1])


# word.word.word passphrases (3+ lowercase parts, optional trailing digits): under a credential key these are
# human passwords, not attribute paths (code paths under a password key are rare and usually have a dot-call)
DOTTED_PHRASE = re.compile(r"[a-zà-ÿ]{2,}(?:\.[a-zà-ÿ]{2,}){2,}\d{0,4}")


def code_shape(v: str) -> bool:
    if any(ch.isdigit() for ch in v):
        return False
    return bool(re.fullmatch(r"[A-Z][A-Z]*(?:_[A-Z]+)+|[a-z]+(?:[A-Z][a-z]+){2,}|(?:[A-Z][a-z]+){3,}|"
                             r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", v))


def _public_material(text: str, pos: int) -> bool:
    b = text.rfind("-----BEGIN ", max(0, pos - 8000), pos)
    if b < 0:
        k = text.rfind("ssh-", max(0, pos - 30), pos)
        return k >= 0 and bool(re.match(r"ssh-(?:rsa|dss|ed25519|ecdsa)[\w-]* AAAA", text[k:pos + 8]))
    head = text[b:b + 48]
    if "PRIVATE" in head or not PUBLIC_PEM.match(head):
        return False
    return text.find("-----END", b, pos) < 0


def _b64_dummy(v: str) -> bool:
    import base64
    import binascii
    try:
        d = base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        t = d.decode("ascii")
    except UnicodeDecodeError:
        return False
    return t.isprintable() and bool(B64_DUMMY_WORDS.search(t))


def _path_wordlike(v: str) -> bool:
    segs = [s for s in re.split(r"[/\\]+", v) if s and s not in (".", "..", "~")]
    if not segs:
        return True
    good = 0
    for s in segs:
        base = re.sub(r"\.[A-Za-z0-9]{1,8}$", "", s)
        if base == "" or base.isdigit() or identifier_like(base) or re.fullmatch(r"[\w.-]{1,3}", base) \
                or re.fullmatch(r"v?\d+(?:\.\d+)*", base) or "@" in base:
            good += 1
    return good == len(segs)


ALL_REASONS = ["example_token", "lockfile", "generic_key", "generic_hex", "public_material", "b64_dummy", "template", "uuid", "version_date", "hash_ctx", "dummy", "type_hint", "algorithm",
               "key_similar", "key_meta", "indirect", "path", "url", "identifier", "seq_repeat", "word5", "shell"]


@register("d03_fp_filters")
def d03_fp_filters(ctx, cands, params):
    apply_to = set(params.get("apply_to", ["entropy", "keyword_assign", "url_credentials"]))
    protect = set(params.get("protect", ["known_tokens", "pem_body"]))
    active = set(params.get("only", ALL_REASONS)) - set(params.get("disable", []))
    action = params.get("action", "keep")
    factor = float(params.get("demote_factor", 0.4))
    out = []
    for c in cands:
        srcs = set(c.sources)
        if not c.decision and "example_token" in active and EXAMPLE_TOKEN.search(c.value):
            c.features["d03_fp"] = "example_token"
            c.decision = "keep"
            out.append(c)
            continue
        if c.decision or not srcs or not srcs <= apply_to or srcs & protect:
            out.append(c)
            continue
        reasons = fp_reasons(ctx, c, first_only=True, active=active)
        if not reasons:
            out.append(c)
            continue
        c.features["d03_fp"] = reasons[0]
        if action == "drop":
            continue
        if action == "demote":
            c.score *= factor
        else:
            c.decision = "keep"
        out.append(c)
    return out
