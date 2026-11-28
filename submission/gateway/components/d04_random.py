"""D-04: keyword-free random-token candidates with a structural allowlist (own code, standard library only).

  d04_random   every [A-Za-z0-9+/=_-] run of min_len+ chars that is not structurally explained
               (hash in a hash context, lockfile, SRI, git sha, UUID, version, data: URI / known mime
               base64 prefix, CSS colour, numeric id, path, identifier made of words) gets a randomness
               score in [0, 1]:
                 method "entropy"  Shannon entropy against a charset-specific threshold (hex / base64 / alnum)
                 method "rand"     length-aware test: probability that a uniformly random string of this
                                   length over the detected alphabet shows a character-class mix and a
                                   distinct-char count at least as extreme as observed (binomial tests per
                                   character class, distinct-count z-test, common-bigram test)
                 method "combo"    geometric mean of the two
               optional word-coverage filter ("words": true): strings mostly made of English/code words
               (small built-in list) are not random and their score is scaled down.
               Candidates below params.emit_min are not emitted; the config threshold decides the rest.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter

from gateway.registry import register

TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_\-]+={0,2}$")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
VERSION_RE = re.compile(r"^v?\d+(?:[._\-]\d+)+(?:[._\-]?[A-Za-z]+\d*)?$")
SRI_RE = re.compile(r"(?i)^(?:sha(?:1|224|256|384|512)|md5)[\-_]")
HASH_CTX_RE = re.compile(
    r"(?i)(?:sha\d*|md5|checksum|digest|integrity|hash|fingerprint|etag|commit|revision|\brev\b|\bref\b|"
    r"\boid\b|crc\d*|build[_\-]?id|test[_\-]?vector|expected)")
SECRET_NEAR_RE = re.compile(r"(?i)key|secret|salt|nonce|pass|token|seed")
GIT_URL_RE = re.compile(r"(?i)/(?:commit|commits|tree|blob|compare|raw)/")
LOCKFILES = ("package-lock.json", "yarn.lock", "go.sum", "cargo.lock", "poetry.lock", "pipfile.lock",
             "composer.lock", "pnpm-lock.yaml", "gemfile.lock", "npm-shrinkwrap.json", "packages.lock.json",
             "flake.lock", "mix.lock", "pubspec.lock", "podfile.lock", "gradle.lockfile", "bun.lockb",
             "uv.lock", "conan.lock", "package.resolved")
# base64 prefixes of common binary/mime payloads (magic numbers), own list
MIME_B64 = ("iVBORw0KGgo", "R0lGOD", "/9j/", "PHN2Zy", "PD94bWwg", "UEsDB", "JVBERi0", "AAABAA", "d09GR",
            "d09GMg", "AAEAAAA", "T1RUTw", "UklGR", "SUQz", "GkXfo", "AAAAIGZ0eXA", "AAAAHGZ0eXA",
            "Qk0", "SUkqAA", "TU0AKg", "H4sI", "eJ", "PCFET0NUWVBF", "PGh0bWw", "PHN0eWxl")
DATA_URI_RE = re.compile(r"(?i)(?:base64,|data:[\w.+\-]+/[\w.+\-]+;)")
# crypt(3) / bcrypt / argon prefixes and "ALG:" fingerprint prefixes right before the token
CRYPT_PREFIX_RE = re.compile(r"(?:\$2[abxy]?\$\d\d\$|\$[156]\$(?:rounds=\d+\$)?[^$\s]{0,16}\$|\$argon2\w*\$[^\s]*\$|"
                             r"(?i:sha\d*|md5)[:=])$")
# keys and values that are public by definition
PUBLIC_CTX_RE = re.compile(r"(?i)public[_\- ]?key|\bpub[_\-]?key|site[_\-]?key|publishable|\bpk_(?:live|test)_|"
                           r"public[_\- ]?cert")
# crypto test-vector fields (NIST-style "Field = hex" files): known non-secret field names
TEST_VECTOR_RE = re.compile(r"^\s*(?:IV|NextIV|Tag|AAD|Ciphertext|Plaintext|CT|PT|Output|Input|Verify|Derive|Msg|MD|"
                            r"Digest|Seed|Count|Result|Expected|Mac|MAC|Adata|Payload|QeX|QeY|Qx|Qy|R|S|N|E|Len|COUNT)\s*[=:]")
ID_CTX_RE = re.compile(r"(?i)\b(?:request|req|trace|span|correlation|corr|message|msg|event|order|transaction|tx|run|"
                       r"job|node|instance|object|item|record|row|doc|document|"
                       r"invoice|customer|project|tenant|org|workspace|resource)[_\-. ]?id[\"']?\s*[=:]\s*[\"']?$")
KID_CTX_RE = re.compile(r"(?i)[\"'\b](?:kid|sub|key[_\-]?id|keyid)[\"']?\s*[=:]\s*[\"']?$")
PUBLIC_EXT = (".crt", ".cer", ".pub", ".csr", ".asc", ".gpg", ".sig")
SNAKE_SEG_RE = re.compile(r"^(?:[a-z][a-z0-9]*|[A-Z][A-Z0-9]*|[A-Z][a-z0-9]+|[0-9]+[a-z]*|[0-9]+[A-Z]*)$")
STRUCT_ID_PART_RE = re.compile(r"^(?:\d+|[A-Za-z]+\d*|[A-Za-z]+[_\-][A-Za-z]+)$")

# small hand-made English / code word list (lowercase, >= 3 letters)
WORDS = set("""
the and for are but not you all any can had her was one our out day get has him his how man new now old
see two way who boy did its let put say she too use add api app arg args array async auth await back
base bean bind bit blob body bool boot box buf buffer bug build bus byte bytes cache call case cast cell
char check child class clean clear client clone close cloud code color column command common config
connect console const context control copy core count create css current data date debug default delete
deploy desc dev device dict diff dir disable display doc docs document domain done double down driver
drop dummy dump edit element else empty enable end entry enum env error event example except exec exit
expect export extend extra fail false fetch field file filter final find first fix flag float flow font
form format frame free from func function gen generic get global grid group handle handler hash head
header height help hidden host html http https icon image impl import index info init inner input insert
instance int item items java join json key keys kind label lang last layout left len length level lib
line link list load local lock log login long loop main make manager map mark match max media menu merge
message meta method min mock mode model module mount name native net next node none null num number
object off offset open option options order output over owner package page panel param params parent
parse part pass password patch path peer ping plugin point pool port post prefix prev print private
process prod profile project prop props proto provider proxy public pull push query queue random range
raw read ready record redirect ref reg remote remove render repo request reset resource response rest
result return right role root route row rule run runtime safe sample save scale schema scope screen
script search secret section select self send server service session set setting settings setup shape
shared short show side sign signal simple single size skip slot sort source space spec split src stack
start state static status step stop storage store str stream string struct style sub success super
switch sync system tab table tag target task temp template test text then thread time timeout title
token tool top total trace track tree true type types unit update upload url user users util utils
valid value values var version view void wait warn web widget width window word work worker wrap write
xml yaml zone about above after again against also always another because before being below between
both change could each every found give good great group hand have here high home just keep know large
later least like little look made many might more most much must need never number only other people
place point right same should small some still such take than that their them there these they thing
think this those three through under until very want well were what when where which while will with
without world would year your account address admin agent alpha beta gamma delta amount angle answer
apply area attach attr audio author avatar background balance bank basic batch bill block blue board
book border bottom branch brand browser bucket business button cancel card cart category center chain
channel chart chat child city claim click code collection comment company compare complete component
compute condition connection contact container content contract cookie country course credit cron
customer dark dashboard database deep design detail dialog direct disk dispatch domain download draft
dynamic email encode decode encrypt decrypt engine entity environment exception factory feature feed
filter folder footer force forward frontend backend gateway green guest health history hook hover id
inline integration internal invoice issue item job kernel language layer light limit listener live
logger mail manual memory merchant middleware mobile monitor mouse network notification office order
orders payment payload permission phone photo pipeline platform policy portal preview price primary
product progress protocol queue quick reader receive red region release remote report request require
retry review router sandbox scheduler secondary security select sender server shop slack snapshot
social socket staging stage standard stats store stripe subscription summary support table tenant
theme ticket timer today topic transaction transform trigger upload valid vendor video volume webhook
white worker yellow zero alpha omega hello world foo bar baz qux test demo sample example dummy fake
mock lorem ipsum dolor sit amet consectetur adipiscing elit
""".split())
_MAX_WORD = max(len(w) for w in WORDS)

# frequent English / code letter bigrams (own list, case-folded)
COMMON_BIGRAMS = frozenset("""
th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro
ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so
rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl
ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag ap gr od bo sp rd do uc bu ei ov by rm ep tt oc
fa ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru ug ds lt pi rc rr eg au ck ew
mu br bi pt ak pu ui rg ib tl ny ki rk ys ob mm fu ph og ms ye ud mb ip ub oi rl gu dr hr cc tw ft wn nu af hu
nn eo vo rv nf xp gn sm fl iz ok nl my gl aw ju oa eq sy if
""".split())
_P_COMMON = len(COMMON_BIGRAMS) / (26 * 26)

_SPLIT_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def shannon(s: str) -> float:
    n = len(s)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


# ------------------------------------------------------------------ alphabet / classes

def alphabet(tok: str):
    """(name, size, class fractions) of the most plausible alphabet the token was drawn from."""
    has_lower = any("a" <= ch <= "z" for ch in tok)
    has_upper = any("A" <= ch <= "Z" for ch in tok)
    body = tok.rstrip("=")
    if HEX_RE.match(body):
        if has_lower and has_upper:
            return "hexmixed", 22, {"digit": 10 / 22, "lower": 6 / 22, "upper": 6 / 22}
        return "hex", 16, {"digit": 10 / 16, "alpha": 6 / 16}
    sym = sum(1 for ch in body if ch in "+/_-")
    if sym:
        return "b64", 64, {"digit": 10 / 64, "lower": 26 / 64, "upper": 26 / 64, "sym": 2 / 64}
    if has_lower and has_upper:
        return "alnum", 62, {"digit": 10 / 62, "lower": 26 / 62, "upper": 26 / 62}
    return "alnum1", 36, {"digit": 10 / 36, "alpha": 26 / 36}


def class_counts(tok: str, classes) -> dict:
    out = {k: 0 for k in classes}
    for ch in tok:
        if ch.isdigit():
            k = "digit"
        elif "a" <= ch <= "z":
            k = "lower" if "lower" in out else "alpha"
        elif "A" <= ch <= "Z":
            k = "upper" if "upper" in out else "alpha"
        else:
            k = "sym"
        if k in out:
            out[k] += 1
    return out


def _binom_cdf(x: int, n: int, p: float) -> float:
    """P(X <= x), X ~ Bin(n, p); exact sum (n is small: token length)."""
    if x >= n:
        return 1.0
    q = 1.0 - p
    term = q ** n
    total = term
    for k in range(1, x + 1):
        term *= (n - k + 1) / k * p / q
        total += term
    return min(1.0, total)


def _binom_sf(x: int, n: int, p: float) -> float:
    """P(X >= x)."""
    if x <= 0:
        return 1.0
    return max(0.0, 1.0 - _binom_cdf(x - 1, n, p))


_DISTINCT_CACHE: dict = {}


def _distinct_stats(k: int, n: int):
    """Mean and std of the number of distinct symbols in n uniform draws from k symbols (exact formulas)."""
    key = (k, n)
    r = _DISTINCT_CACHE.get(key)
    if r is None:
        a = (1 - 1 / k) ** n
        b = (1 - 2 / k) ** n
        mean = k * (1 - a)
        var = k * a + k * (k - 1) * b - (k * a) ** 2
        r = _DISTINCT_CACHE[key] = (mean, math.sqrt(max(var, 1e-9)))
    return r


def _norm_cdf(z: float) -> float:
    return 0.5 * math.erfc(-z / math.sqrt(2))


def randomness_p(tok: str) -> float:
    """Probability-like measure that a uniformly random string over the detected alphabet looks at least as
    'unbalanced' as tok (class mix and distinct-char count). 1 = perfectly typical, tiny = not random."""
    body = tok.rstrip("=")
    n = len(body)
    if n < 6:
        return 0.0
    name, k, fr = alphabet(body)
    cc = class_counts(body, fr)
    ps = []
    for cls, f in fr.items():
        x = cc.get(cls, 0)
        exp = n * f
        if x < exp:
            ps.append(_binom_cdf(x, n, f))
        else:
            ps.append(_binom_sf(x, n, f))
    p_cls = min(1.0, min(ps) * len(ps)) if ps else 1.0
    mean, sd = _distinct_stats(k, n)
    d = len(set(body))
    p_dist = min(1.0, 2 * _norm_cdf((d + 0.5 - mean) / sd)) if d < mean else 1.0
    # common letter bigrams (identifiers, words): a random string has few of them
    low = body.lower()
    pairs = [low[i:i + 2] for i in range(n - 1) if low[i].isalpha() and low[i + 1].isalpha()]
    p_bi = 1.0
    if len(pairs) >= 4:
        hits = sum(1 for pr in pairs if pr in COMMON_BIGRAMS)
        p_bi = _binom_sf(hits, len(pairs), _P_COMMON)
    return min(p_cls, p_dist, p_bi * 3)


# ------------------------------------------------------------------ entropy with charset thresholds

ENTROPY_THR = {"hex": 3.0, "hexmixed": 3.4, "alnum1": 3.3, "alnum": 3.6, "b64": 3.8}


def entropy_score(tok: str, thr: dict) -> float:
    body = tok.rstrip("=")
    name, k, _ = alphabet(body)
    h = shannon(body)
    t = thr.get(name, 3.5)
    # cap: a short string cannot reach log2(k); scale the threshold by the attainable maximum
    hmax = min(math.log2(k), math.log2(len(body)))
    t = min(t, 0.85 * hmax)
    return max(0.0, min(1.0, 0.5 + (h - t) / 1.0))


def rand_score(tok: str) -> float:
    p = randomness_p(tok)
    if p <= 0:
        return 0.0
    # p = 1 -> 1.0, p = 1e-2 -> 0.6, p = 1e-4 -> 0.2, p < 1e-5 -> 0
    return max(0.0, min(1.0, 1.0 + math.log10(p) / 5.0))


# ------------------------------------------------------------------ word coverage

def word_coverage(tok: str) -> float:
    """Fraction of the token's letters covered by dictionary words (>= 3 letters; 3-letter words count
    only when they are a whole camel/snake segment)."""
    letters = sum(1 for ch in tok if ch.isalpha())
    if not letters:
        return 0.0
    covered = 0
    for seg in _SPLIT_CAMEL.findall(tok):
        if not seg.isalpha():
            continue
        s = seg.lower()
        if s in WORDS:
            covered += len(s)
            continue
        if len(s) < 4:
            continue
        # DP: maximal letters covered by words of length >= 4 inside the segment
        n = len(s)
        best = [0] * (n + 1)
        for i in range(n - 1, -1, -1):
            b = best[i + 1]
            for L in range(4, min(_MAX_WORD, n - i) + 1):
                if s[i:i + L] in WORDS:
                    b = max(b, L + best[i + L])
            best[i] = b
        covered += best[0]
    return covered / letters


# ------------------------------------------------------------------ structural allowlist

def line_start_ok(text: str, s: int, win: str) -> bool:
    """True when the window starts at the beginning of the token's line (so ^-anchored rules are valid)."""
    i = s - 1
    k = 0
    while i >= 0 and text[i] != "\n" and k <= 200:
        i -= 1
        k += 1
    return k <= 200


def is_lockfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name in LOCKFILES or name.endswith((".lock", ".sum"))


def structural_reason(tok: str, text: str, s: int, e: int, line: str) -> str:
    """Non-empty reason when the token is explained by structure (not a secret).
    line: the local window of the token's line (at most ~200 chars before, 100 after)."""
    body = tok.rstrip("=")
    n = len(body)
    if body.isdigit():
        return "numeric"
    if UUID_RE.fullmatch(tok) or UUID_RE.search(tok):
        return "uuid"
    if VERSION_RE.match(tok):
        return "version"
    if SRI_RE.match(tok):
        return "sri"
    prev = text[s - 1] if s > 0 else ""
    nxt = text[e] if e < len(text) else ""
    if prev == "#" and HEX_RE.match(body) and n in (3, 4, 6, 8):
        return "css_color"
    if prev == "\\" or (prev == "%" and HEX_RE.match(tok[:2])):
        return "escape"
    if tok.startswith(MIME_B64):
        return "mime_b64"
    if tok.startswith("eyJ") and (decoded_text(tok) or decoded_text(tok[:(len(tok) // 4) * 4]) or "").startswith("{"):
        return "jwt_part"           # base64 JSON (JWT header / payload): owned by the JWT format rule
    if "EXAMPLE" in tok:
        return "example"            # vendor documentation values (AKIA...EXAMPLE and the like)
    before = text[max(0, s - 40):s]
    if DATA_URI_RE.search(before):
        return "data_uri"
    if CRYPT_PREFIX_RE.search(before):
        return "crypt_hash"
    # modular crypt format with '.'/'$' inside the hash ($2b$12$salt.hash, pbkdf2_sha1$iter$salt$hash)
    w0 = s
    while w0 > 0 and w0 > s - 200 and not text[w0 - 1].isspace() and text[w0 - 1] not in "\"'`(,;":
        w0 -= 1
    word_before = text[w0:s]
    if word_before.count("$") >= 2 or re.match(r"\$(?:2[abxy]?|1|5|6|argon2\w*|scrypt|pbkdf2\w*)\$", word_before):
        return "crypt_hash"
    if ID_CTX_RE.search(before) or KID_CTX_RE.search(before) or before.endswith(("GA1.2.", "GA1.1.", "GS1.1.")):
        return "id_ctx"
    # body of a PEM block that is not a private key (certificate, public key, CSR)
    if B64_RE.match(tok):
        back = text[max(0, s - 8000):s]
        b = back.rfind("-----BEGIN ")
        if b >= 0 and "-----END" not in back[b:] and "PRIVATE" not in back[b:b + 60]:
            return "pem_public"
    # code identifiers: called / declared functions, member access, snake_case of single-case segments
    if nxt == "(" or text[max(0, s - 2):s] == "->" or (prev == "." and nxt in ".(" and word_coverage(tok) >= 0.3):
        return "identifier"
    if "_" in body and not any(ch in body for ch in "+/-"):
        segs = [g for g in body.split("_") if g]
        if len(segs) >= 2 and all(SNAKE_SEG_RE.match(g) for g in segs):
            return "identifier"
    if PUBLIC_CTX_RE.search(line):
        return "public"
    if TEST_VECTOR_RE.match(line) and line_start_ok(text, s, line):
        return "test_vector"
    if HEX_RE.match(body):
        near = text[max(0, s - 32):s]
        if "\n" in near:
            near = near[near.rindex("\n") + 1:]
        if (HASH_CTX_RE.search(near) and not SECRET_NEAR_RE.search(near[-16:])) or GIT_URL_RE.search(line):
            return "hash_ctx"
        if n in (40, 64) and (body.islower() or body.isupper()) and ("@" in before[-2:] or prev == "@"):
            return "git_pin"
        if prev in ".:" and nxt in ".:":
            return "hex_dotted"
    # dotted identifiers / hostnames / file names: a.b.c, foo.js
    if (prev == "." and nxt in ".(") or (nxt == "." and e + 1 < len(text) and text[e + 1].isalpha()
                                        and not HEX_RE.match(body)):
        if word_coverage(tok) > 0.3 or not any(ch.isdigit() for ch in tok):
            return "dotted"
    # paths: a/b/c with word-ish segments
    if "/" in body:
        parts = [p for p in body.split("/") if p]
        longest = max(parts, key=len) if parts else ""
        if len(parts) >= 2 and (len(longest) <= 12 or word_coverage(longest) >= 0.5):
            return "path"
    if body.startswith("0x") and HEX_RE.match(body[2:] or "x") and n <= 18:
        return "hex_literal"
    # placeholders / repeated chars
    if len(set(body.lower())) <= 3:
        return "repeated"
    if re.fullmatch(r"(?i)x{4,}|(?:your|my|example|sample|dummy|test|fake|placeholder|changeme)(?:[_\-][\w\-]*)?", body):
        return "placeholder"
    return ""


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    return sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) / len(b)


def decoded_text(tok: str):
    """Text behind a hex / base64 token when it decodes to printable ASCII, else None."""
    body = tok
    raw = None
    if HEX_RE.match(body) and len(body) % 2 == 0:
        try:
            raw = bytes.fromhex(body)
        except ValueError:
            raw = None
    elif B64_RE.match(body) or B64URL_RE.match(body):
        pad = body.rstrip("=")
        pad = pad + "=" * (-len(pad) % 4)
        try:
            raw = base64.b64decode(pad.replace("-", "+").replace("_", "/"), validate=True)
        except (binascii.Error, ValueError):
            raw = None
    if not raw or _printable_ratio(raw) < 0.95:
        return None
    return raw.decode("ascii", "replace")


def sequential_hex(body: str) -> bool:
    if len(body) < 8 or len(body) % 2:
        return False
    b = bytes.fromhex(body)
    steps = sum(1 for i in range(len(b) - 1) if b[i + 1] - b[i] in (1, 0, -1))
    return steps >= 0.5 * (len(b) - 1)


HEX_KEY_LENGTHS = (32, 48, 56, 64, 96, 128)
# decoded text that carries structure (spaces, paths, lists, markup) is data, not a credential
ENCODED_TEXT_RE = re.compile(r"[ /;,<>{}\"\n]")


def _random_inner(dec: str, thr: dict, word_cov: float) -> bool:
    """True when the decoded text contains a random-looking token of 16+ chars (an encoded secret)."""
    inner = max(re.findall(r"[A-Za-z0-9+/_\-]{16,}", dec), key=len, default="")
    return bool(inner) and word_coverage(inner) < word_cov and rand_score(inner) >= 0.5 \
        and entropy_score(inner, thr) >= 0.5


# ------------------------------------------------------------------ component

@register("d04_random")
def d04_random(ctx, cands, params):
    """params:
        method      "entropy" | "rand" | "combo" (default "combo")
        words       true: apply the word-coverage filter (default true)
        word_cov    coverage above which a token counts as words (default 0.5)
        min_len     minimum token length (default 16); min_len_hex (default = min_len)
        max_len     longer tokens are skipped (default 200: blobs are data, not keys)
        emit_min    candidates scoring below this are not emitted (default 0.05)
        score_cap   maximum score (default 1.0)
        thr         charset thresholds for "entropy" (default ENTROPY_THR)
        skip_lockfiles (true), kind ("secret")
        require_digit  tokens without any digit are skipped (default true)
    """
    method = params.get("method", "combo")
    use_words = bool(params.get("words", True))
    word_cov = float(params.get("word_cov", 0.5))
    min_len = int(params.get("min_len", 16))
    min_len_hex = int(params.get("min_len_hex", min_len))
    max_len = int(params.get("max_len", 200))
    emit_min = float(params.get("emit_min", 0.05))
    cap = float(params.get("score_cap", 1.0))
    thr = dict(ENTROPY_THR)
    thr.update(params.get("thr") or {})
    kind = params.get("kind", "secret")
    require_digit = bool(params.get("require_digit", True))
    skip_lock = bool(params.get("skip_lockfiles", True))
    decode_check = bool(params.get("decode_check", True))
    hex_prior = bool(params.get("hex_prior", True))
    hex40_mult = float(params.get("hex40_mult", 0.45))
    hex_odd_mult = float(params.get("hex_odd_mult", 0.5))
    hex_ascii_score = float(params.get("hex_ascii_score", 0.8))
    stats = Counter()
    for rel, text in ctx.files.items():
        if skip_lock and is_lockfile(rel):
            continue
        if rel.lower().endswith(PUBLIC_EXT):
            continue
        for m in TOKEN_RE.finditer(text):
            tok = m.group(0)
            s, e = m.start(), m.end()
            # trim leading/trailing separators that are rarely part of a key
            while tok and tok[0] in "-_/+=":
                tok = tok[1:]
                s += 1
            while tok and tok[-1] in "-_/+":
                tok = tok[:-1]
                e -= 1
            n = len(tok)
            body = tok.rstrip("=")
            is_hex = bool(HEX_RE.match(body))
            if n < (min_len_hex if is_hex else min_len) or n > max_len:
                continue
            if require_digit and not any(ch.isdigit() for ch in tok):
                stats["no_digit"] += 1
                continue
            if not any(ch.isalpha() for ch in tok):
                dec = decoded_text(tok) if (decode_check and n >= 32 and n % 2 == 0) else None
                if dec is None or not _random_inner(dec, thr, word_cov):
                    stats["numeric"] += 1
                    continue
                stats["hex_ascii"] += 1
                cands.append(ctx.candidate(rel, s, e, kind=kind, score=min(cap, hex_ascii_score),
                                           source="d04_random", features={"d04_alpha": "hex_ascii"}))
                continue
            ls, le = ctx.line_bounds(rel, s)
            line = text[max(ls, s - 200):min(le, e + 100)]
            why = structural_reason(tok, text, s, e, line)
            if why:
                stats[why] += 1
                continue
            if is_hex and sequential_hex(body if len(body) % 2 == 0 else body[:-1]):
                stats["sequential"] += 1
                continue
            dec = decoded_text(tok) if decode_check else None
            if dec is not None and ":" in dec and all(STRUCT_ID_PART_RE.match(p) for p in dec.split(":")):
                stats["encoded_id"] += 1        # base64 of "Type:123" / "invoice:7:offset:3" ids and cursors
                continue
            if dec is not None and ENCODED_TEXT_RE.search(dec) and not _random_inner(dec, thr, word_cov):
                stats["encoded_text"] += 1      # base64/hex of header values, mime types, prose
                continue
            a, b = entropy_score(tok, thr), rand_score(tok)
            if method == "entropy":
                sc = a
            elif method == "rand":
                sc = b
            else:
                sc = math.sqrt(a * b)
            cov = 0.0
            if use_words:
                cov = word_coverage(tok)
                if cov >= word_cov:
                    sc *= max(0.0, 1.0 - cov)
            if is_hex and hex_prior:
                if n == 40 and (body.islower() or body.isupper()):
                    sc *= hex40_mult          # sha1 / git object ids
                elif n < 32 and n not in (24,):
                    sc *= hex_odd_mult        # short hex: IVs, tags, ids, colours, truncated hashes
            sc = min(cap, sc)
            if sc < emit_min:
                stats["low"] += 1
                continue
            stats["emit"] += 1
            cands.append(ctx.candidate(rel, s, e, kind=kind, score=round(sc, 4), source="d04_random",
                                       features={"d04_cov": round(cov, 2), "d04_alpha": alphabet(body)[0],
                                                 "d04_ent": round(a, 3), "d04_rand": round(b, 3)}))
    ctx.policy.setdefault("d04_stats", {}).update(stats)
    return cands
