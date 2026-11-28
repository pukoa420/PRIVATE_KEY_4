"""D-11 password shape: a hand-weighted "is this string a human-chosen (or fake CredData) password?" scorer.

Idea (PassFinder-style password model, written as rules; StarCoder-style trigger words for context):
human passwords are not random. They are words + digits + symbols, Season/Name + year, Name + digits + "!",
keyboard walks, leetspeak, word-word-word passphrases (often with trailing digits), German words, and the
lowercase / mixed random strings CredData uses as fake passwords. Identifiers, env-var names, paths,
versions, dictionary words, camelCase names and template references are not.

  pw_shape(value) -> (score in [0, 1], class)       the scorer, usable by other components

Components (prefix d11_):
  d11_pw_assign    key (=|:|:=|=>) value on one line, ANY key; mask when the value's shape is strong enough
                   for the key's class (auth key: low bar; weak key like *_code/*_phrase: medium; neutral: high)
                   also CLI flags (--password X, /password:'X', -p X)
  d11_pw_trigger   quoted literals (and unquoted tokens after is/was/still/->/:/=) within ~100 chars after an
                   auth trigger word (password, login, credentials, passwort, ...), comments included
  d11_pw_literal   any quoted literal whose shape alone is unmistakably a human password (Word+Year+!, leet)
  d11_pw_rescore   re-score keyword_assign / url_credentials candidates by shape: demote env-var names,
                   paths, versions, references, plain words (opt-in, precision)
"""
from __future__ import annotations

import functools
import math
import re

from gateway.registry import register

# ------------------------------------------------------------------ letter statistics (hand-set)

# Well-known approximate English letter frequencies (percent); public textbook values, rounded.
_EN_FREQ = {
    "e": 12.0, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7, "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3,
    "l": 4.0, "c": 2.8, "u": 2.8, "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5,
    "v": 1.0, "k": 0.8, "j": 0.15, "x": 0.15, "q": 0.1, "z": 0.1,
}
_LOG_UNI = {c: math.log((f / 100.0) * 26.0) for c, f in _EN_FREQ.items()}   # >0 = more common than uniform

# Common English + German letter pairs (hand-written list, the usual top bigrams of both languages).
_COMMON_BIGRAMS = set("""
th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi
ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns ge ly ei ie au ss tz ck sc ac di ec ow wa
pe us ct il im ol pr fo no ad lo et em ni rs ot sh ut un ul ir rt ts mo ab ab ap po rd ow tr wi ho ke
ag uc ig am mi id so ia ai ie ee oo ue ui fe fi ff gr br cr dr fr pl bl cl fl gl sl sp sk sm sn sw
na nc nk ld lt mp rn rm rk rl rv ry ty ny vi vo va bo bu da du fa fu ga go gu ja jo ka ki ko ku pa pu
qu sa su to tu ze zu we wo wh ye yo ki gs nz rg rz hn hr hl hm ht hw nn mm pp tt rr bb dd gg ah eh oh
uh iv ev av ov um ub ug uf ud ak ek ok ik eb ob ib ef if of uf eg og ep op ip up ex ax ox ys yt ey ay oy
ue ae oe er ck ft pt xt
""".split())

_VOWELS = set("aeiouäöüy")
_LEET_MAP = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s",
                           "7": "t", "8": "b", "9": "g"})

_WORDCH = "A-Za-zÄÖÜäöüß"

# ------------------------------------------------------------------ shape regexes

RE_WS = re.compile(r"\s")
RE_TEMPLATE = re.compile(r"\$\{|\{\{|%\(|^\$[A-Za-z_]|^%[A-Za-z_]+%$|^<[^>]*>$|^\[.*\]$|^\*+$|^x{3,}$|^\.\.\.|\{\}|%s|%d",
                         re.I)
RE_PLACEHOLDER_WORD = re.compile(
    r"(?i)^(?:changeme|change_me|your[_\-]?\w*|example\w*|sample\w*|dummy\w*|placeholder\w*|redacted|"
    r"none|null|nil|true|false|undefined|empty|default|required|optional|string|password|passwd|secret|token|"
    r"hidden|masked|todo|tbd|test|testing|foo|bar|baz|foobar|qux|abc|xxx+|n/?a)$")
RE_VERSION = re.compile(r"^[\^~<>=v]*\d+(?:\.\d+)+(?:[-+.\w]*)$")
RE_NUMBER = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
RE_HEX = re.compile(r"^[0-9a-fA-F]+$")
RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RE_ENVNAME = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
RE_HOSTLIKE = re.compile(r"^[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:com|net|org|io|de|dev|local|internal|cloud|"
                         r"systems|corp|lan|svc|cluster|eu|us|co|uk|app|ai|info|biz|gov|edu)$", re.I)
RE_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?(?::\d+)?$")
RE_EMAIL = re.compile(r"^[\w.+\-]+@[\w\-]+\.[\w.\-]+$")
RE_REF = re.compile(r"^(?:self|this|os|process|config|settings|env|cfg|conf|params|args|opts|options|request|"
                    r"req|ctx|context|app|data|props|state|user|vars|secrets|values)[.\[]", re.I)
RE_DOTTED_ID = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$")
RE_CALLISH = re.compile(r"[()\[\]{}<>]")
RE_CAMEL = re.compile(r"^(?:[a-z]+(?:[A-Z][a-z]+)+|(?:[A-Z][a-z]+){2,})$")
RE_HEADER = re.compile(r"^[A-Z][a-z]+(?:-[A-Z][a-z]*)+(?:-\d+)?$")

# human patterns
_SYM = r"[!@#$%&*?+=~^]"
RE_WORD_YEAR = re.compile(rf"^[{_WORDCH}]{{3,16}}{_SYM}?(?:19|20)\d\d{_SYM}{{0,2}}$")
RE_YEAR_WORD = re.compile(rf"^(?:19|20)\d\d{_SYM}?[{_WORDCH}]{{3,16}}{_SYM}{{0,2}}$")
RE_NAME_DIG_SYM = re.compile(rf"^[{_WORDCH}]{{3,18}}\d{{1,4}}{_SYM}{{1,3}}$")
RE_NAME_SYM_DIG = re.compile(rf"^[{_WORDCH}]{{3,18}}{_SYM}{{1,2}}\d{{1,4}}{_SYM}?$")
RE_WORD_DIG = re.compile(rf"^[{_WORDCH}]{{3,18}}\d{{1,4}}$")
RE_PASSPHRASE = re.compile(rf"^[{_WORDCH}]{{2,14}}(?:([-._+])[{_WORDCH}]{{2,14}}){{1,5}}(\d{{0,4}}){_SYM}?$")
RE_KEYWALK = re.compile(r"(?i)(?:qwert|qwertz|asdf|yxcv|zxcv|wasd|1qaz|2wsx|3edc|q1w2|1q2w|zaq1|xsw2|"
                        r"123456|654321|abc123|112233|password1|passw0rd|p@ss|letmein|iloveyou|trustno1)")
RE_LEET_INNER = re.compile(rf"(?<=[{_WORDCH}])[@$01345789!](?=[{_WORDCH}])")
RE_ALNUM_SYM = re.compile(r"^[\x21-\x7e]+$")
RE_UNI_WORD_DIG = re.compile(r"^[^\W\d_]{3,16}\d{2,4}[!@#$%&*?+]{0,2}$")
RE_STRUCT = re.compile(r"[/\\:;|,&=%<>\"'`(){}\[\]]|\.\.|__")
RE_B64ISH = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
RE_SLUG_NUM = re.compile(r"^[A-Za-z]+(?:[-_.][A-Za-z]+)*[-_.]v?\d+(?:[-_.][A-Za-z0-9]+)*$")
_TECH = re.compile(r"(?i)sql|https?|json|xml|yaml|ssh|tcp|udp|html|css|dns|tls|ssl|cfg|ctx|src|dst|pkg|lib|"
                   r"bin|tmp|usr|mgr|svc|srv|cmd|msg|img|btn|nav|oauth|api|npm|jwt|rpc|grpc|kms|iam|ldap|smtp|imap")

# meta words: a value made of these is a name / reference, not a password
_META = {"secret", "secrets", "token", "tokens", "password", "passwords", "passwd", "pass", "pwd", "key", "keys",
         "cred", "creds", "credential", "credentials", "auth", "api", "apikey", "tls", "ssl", "cert", "certs",
         "env", "vault", "name", "header", "file", "path", "test", "fake", "dummy", "example", "sample",
         "placeholder", "default", "value", "id", "client", "access", "private", "public", "user", "username",
         "login", "config", "setting", "settings", "field", "input", "label", "hash", "salt", "nonce", "session",
         "cookie", "bearer", "basic", "oauth", "jwt", "refresh", "service", "account", "db", "database", "admin"}


def _bigram_common(letters: str) -> float:
    pairs = [letters[i:i + 2] for i in range(len(letters) - 1)]
    pairs = [p for p in pairs if p.isalpha()]
    if not pairs:
        return 1.0
    return sum(1 for p in pairs if p in _COMMON_BIGRAMS) / len(pairs)


def _unigram_ll(letters: str) -> float:
    xs = [_LOG_UNI.get(c) for c in letters]
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else 0.0


def _max_consonant_run(letters: str) -> int:
    best = run = 0
    for ch in letters:
        if ch.isalpha() and ch not in _VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def wordiness(s: str) -> float:
    """~1 for natural-language words (English/German), ~0 for random letter strings."""
    low = _TECH.sub("a", s.lower())
    letters = "".join(ch for ch in low if ch.isalpha())
    if len(letters) < 3:
        return 0.5
    big = _bigram_common(letters)
    uni = _unigram_ll(letters)            # English words ~ +0.6, uniform random ~ -0.2
    vow = sum(1 for ch in letters if ch in _VOWELS) / len(letters)
    run = _max_consonant_run(letters)
    w = 0.55 * big + 0.25 * max(0.0, min(1.0, (uni + 0.2) / 0.8)) + 0.2 * (1.0 if 0.25 <= vow <= 0.65 else 0.0)
    if run >= 4:
        w -= 0.15 * (run - 3)
    return max(0.0, min(1.0, w))


def _parts(v: str) -> list:
    return [p for p in re.split(r"[-._+/:]|(?<=[a-z])(?=[A-Z])", v) if p]


def _all_meta(parts) -> bool:
    return any(p.lower().rstrip("0123456789") in _META for p in parts)


@functools.lru_cache(maxsize=262144)
def pw_shape(v: str) -> tuple:
    """(score, class). score ~ P(v is a password-like secret value) from its shape alone."""
    n = len(v)
    if n < 4 or n > 72 or RE_WS.search(v):
        return 0.0, "reject"
    if not v.isascii() and any(ord(c) > 127 and c not in "äöüÄÖÜß" for c in v):
        if RE_UNI_WORD_DIG.match(v):
            return 0.75, "uni_word_digit"
        return 0.0, "reject"
    if v[0] in "-/\\#.!" or v[-1] in "-/\\":
        return 0.0, "reject"
    if RE_TEMPLATE.search(v) or RE_PLACEHOLDER_WORD.match(v):
        return 0.0, "template"
    if RE_VERSION.match(v) or RE_NUMBER.match(v):
        return 0.05, "number"
    if RE_UUID.match(v):
        return 0.1, "uuid"
    if RE_IP.match(v) or RE_EMAIL.match(v) or RE_HOSTLIKE.match(v) or "://" in v:
        return 0.0, "netloc"
    if v.startswith(("/", "~/", "./", "../")) or (v.count("/") >= 2 and wordiness(v) >= 0.45
                                                   and not re.search(r"[A-Z].*\d|\d.*[A-Z]", v)):
        return 0.0, "path"
    if RE_ENVNAME.match(v):
        return 0.05, "envname"
    if RE_REF.match(v) or RE_CALLISH.search(v):
        return 0.05, "ref"
    if RE_DOTTED_ID.match(v) and (re.search(r"[a-z][A-Z]", v) or min(len(p) for p in v.split(".")) <= 2):
        return 0.05, "ref"
    if RE_HEADER.match(v):
        return 0.05, "header"
    lo = sum(1 for c in v if c.islower())
    up = sum(1 for c in v if c.isupper())
    di = sum(1 for c in v if c.isdigit())
    sy = n - lo - up - di
    letters = lo + up
    if RE_STRUCT.search(v):
        if RE_B64ISH.match(v) and n >= 12 and (up and lo or v.endswith("=")):
            return 0.55, "b64ish"
        return 0.2, "structured"
    if RE_HEX.match(v) and di and n >= 8:
        return (0.55 if n >= 16 else 0.45), "hex"
    if RE_KEYWALK.search(v) and n >= 6:
        return 0.4, "keywalk"         # weak defaults: CredData labels most of them as decoys
    if RE_WORD_YEAR.match(v) or RE_YEAR_WORD.match(v):
        w = wordiness(re.sub(r"[^A-Za-zÄÖÜäöüß]", "", v))
        cap = v[0].isupper()
        s = 0.6 + (0.15 if cap else 0.0) + (0.2 if sy else 0.0) - (0.15 if w < 0.35 else 0.0)
        return min(s, 0.97), "word_year"
    if RE_NAME_DIG_SYM.match(v) or RE_NAME_SYM_DIG.match(v):
        return (0.95 if v[0].isupper() else 0.85), "name_digit_symbol"
    if letters >= 3 and n >= 6 and up + lo >= 3:
        inner = RE_LEET_INNER.findall(v)
        dig_inner = [c for c in inner if c.isdigit()]
        if (dig_inner or len(inner) >= 2) and len(inner) >= 2 and n <= 24 and v.count("@") <= 1 and "!" not in v[:-1] \
                and not RE_HEX.match(v):
            deleet = v.translate(_LEET_MAP)
            if deleet.isalpha() and wordiness(deleet) >= 0.45:
                return 0.88, "leet"
    if RE_SLUG_NUM.match(v):
        return 0.25, "slug"
    if di and RE_CAMEL.match(re.sub(r"\d+", "", v)) and wordiness(re.sub(r"\d+", "", v)) >= 0.55:
        return 0.15, "camel"
    m = RE_PASSPHRASE.match(v)
    if m:
        parts = _parts(v)
        if _all_meta(parts):
            return 0.1, "ident"
        digits = bool(m.group(2))
        sep = m.group(1)
        nwords = len([p for p in re.split(r"[-._+]", v) if p])
        if v.upper() == v:
            return 0.1, "ident"
        if digits:
            return (0.75 if nwords >= 3 else 0.6), "passphrase"
        if sep == "." or sep == "_":
            return (0.5 if nwords >= 3 else 0.2), "passphrase_dotted"
        return (0.55 if nwords >= 3 else 0.3), "passphrase"
    if RE_WORD_DIG.match(v):
        w = wordiness(v.rstrip("0123456789"))
        if w < 0.4 and n >= 6:
            return 0.75, "gibberish_digit"
        return 0.45, "word_digit"
    if v.isalpha():
        if RE_CAMEL.match(v) and wordiness(v) >= 0.45:
            return 0.1, "camel"
        if v.isupper() and n <= 12:
            # short all-caps: acronym / enum unless clearly random
            w = wordiness(v)
            return (0.45 if w < 0.25 and n >= 8 else 0.1), "caps"
        w = wordiness(v)
        if n >= 5 and w < 0.35:
            return 0.72, "gibberish"
        if n >= 4 and w < 0.42:
            return 0.5, "gibberish_weak"
        return 0.12, "word"
    # mixed: letters + digits (+ symbols)
    classes = (lo > 0) + (up > 0) + (di > 0) + (sy > 0)
    parts = _parts(v)
    if _all_meta(parts) and wordiness(v) >= 0.45:
        return 0.1, "ident"
    if re.match(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$", v) and wordiness(v) >= 0.5:
        return 0.15, "snake"
    if classes >= 3 and n >= 6:
        if sy > 3 or n > 20:
            return 0.6, "complex_long"
        return (0.8 if n >= 8 else 0.65), "complex"
    if classes == 2 and n >= 8 and letters >= 3 and di >= 2:
        w = wordiness(v)
        return (0.65 if w < 0.45 else 0.4), "alnum"
    if classes == 2 and sy and letters >= 4:
        w = wordiness(v)
        return (0.55 if w < 0.4 else 0.2), "letters_symbols"
    return 0.3, "other"


# ------------------------------------------------------------------ key / trigger classes

STRONG_AUTH = re.compile(
    r"(?i)(?:passw(?:or)?d|passwort|kennwort|passphrase|passcode|passwd|pwd|_pw\b|\bpw\b|\bpass\b|_pass\b|pass_|"
    r"secret|credential|creds?\b|unlock|sesame|auth|api[_\-]?key|apikey|"
    r"access[_\-]?key|private[_\-]?key|token|kennung|zugang)")
WEAK_KEY = re.compile(r"(?i)(?:login|logon|key|code|phrase|word|pin\b|salt|nonce|seed|blob|material|cipher|signing|sig\b|hmac)")
NEG_KEY = re.compile(r"(?i)(?:name|file|path|dir|url|uri|host|port|user(?:name)?$|email|mail|env|field|label|"
                     r"header|type|algo|algorithm|length|len|size|min|max|count|policy|hint|prompt|placeholder|"
                     r"title|description|text|message|msg|format|pattern|regex|id$|_id\b|version|mode|enabled|"
                     r"required|vault|ref|key_?id|reset|forgot|expire|expiry|ttl|timeout|strength|rule)")
TRIGGER = re.compile(
    r"(?i)(?:passw(?:or)?d|passwort|kennwort|passphrase|passcode|passwd|\bpwd\b|\bpw\b|credentials?|\bcreds\b|"
    r"\blogin\b|\blog[ -]in\b|\bsign[ -]in\b|\bunlock\b|\bsecret\b|\bzugang\b|\bauth\b|\bconnect\w*\(|"
    r"\bopen_conn\w*\(|\bauthenticate\w*\(|\blogin\w*\()")

MARKUP_EXT = {".xml", ".html", ".htm", ".xib", ".storyboard", ".svg", ".plist", ".xhtml", ".vue", ".jsp", ".erb",
              ".cshtml", ".razor", ".xaml", ".csproj", ".resx"}
CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".toml", ".md", ".txt", ".sh",
              ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rst", ".ldif", ".rsp", ".tf", ".tfvars", ".hcl", ".xml",
              ".gradle", ".dockerfile", ".service", ".j2", ".tpl", ".erb", ".sql", ".http", ".log", ".csv", ""}

# key (= | : | := | =>) "value"   (quoted, any file type)
RE_ASSIGN_Q = re.compile(
    r"(?<![\w.\-])(?P<key>[A-Za-z_][\w.\-]{0,60})(?:\\?[\"'`])?[^\S\n]*(?::=|=>|==|=|:)[^\S\n]*(?:[A-Za-z_][\w.]*\()?"
    r"(?P<q>\\?[\"'`])(?P<val>[^\"'`\n\\]{4,72})(?P=q)")
# key = value / key: value  (unquoted, config-like files)
RE_ASSIGN_U = re.compile(
    r"(?<![\w.\-])(?P<key>[A-Za-z_][\w.\-]{0,60})[^\S\n]*(?:=|:)[^\S\n]*(?P<val>[^\s\"'`,;#<>(){}\[\]]{4,72})(?=$|[\s,;]|<)",
    re.M)
# CLI flags: --password X, --password=X, /password:'X', -p X
RE_FLAG = re.compile(
    r"(?i)(?:--?|/)(?:password|passwd|pass|pwd|secret|token|api-?key|auth-?token|p)(?:[=:]|[^\S\n]+)"
    r"(?P<q>[\"']?)(?P<val>[^\s\"'`\\]{4,72})(?P=q)")
RE_QUOTED = re.compile(r"(?P<q>[\"'`])(?P<val>[^\"'`\n\\]{4,72})(?P=q)")
RE_AFTER_WORD = re.compile(r"(?i)(?:\bis\b|\bwas\b|\bstill\b|\bist\b|\bwar\b|\bwith\b|(?<=\s)/(?=\s)|->|=>|(?<![:=\w]):(?![:/])|(?<![=!<>])=(?!=))"
                           r"[^\S\n]*(?P<val>[^\s\"'`,;()<>\[\]{}]{4,72})(?=$|[\s,;)'\"`])")
RE_COMMENT_START = re.compile(r"^\s*(?:#|//|/\*|\*|--|;|<!--|%|rem\b)", re.I)


def _suffix(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    if name.lower().startswith(("dockerfile", ".env")):
        return ".env" if name.lower().startswith(".env") else ".dockerfile"
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def key_class(key: str) -> str:
    k = key.split(".")[-1] if "." in key else key
    if NEG_KEY.search(k) and not re.search(r"(?i)passw|pwd|secret|token", k):
        return "neg"
    if STRONG_AUTH.search(k):
        if NEG_KEY.search(k):
            return "neg"
        return "auth"
    if WEAK_KEY.search(k):
        return "weak"
    return "neutral"


def _clean_val(v: str) -> tuple:
    """strip trailing punctuation that is rarely part of a value (sentence end)."""
    s = 0
    e = len(v)
    while e > s and v[e - 1] in ".,;:)]}>":
        e -= 1
    return s, e


def _add(ctx, cands, have, rel, s, e, score, cls, source, key=""):
    k = (rel, s, e)
    if k in have:
        c = have[k]
        if score > c.score:
            c.score = score
        if source not in c.sources:
            c.sources.append(source)
        return
    c = ctx.candidate(rel, s, e, kind="password", score=score, source=source,
                      features={"pw_shape": cls, "key": key[:40]})
    cands.append(c)
    have[k] = c


def _index(cands, source):
    return {(c.file, c.start, c.end): c for c in cands if source in c.sources}


@register("d11_pw_assign")
def d11_pw_assign(ctx, cands, params):
    """params: auth_min (0.3), weak_min (0.5), neutral_min (0.75), score_mask (0.8), unquoted_code (false)."""
    auth_min = float(params.get("auth_min", 0.3))
    weak_min = float(params.get("weak_min", 0.5))
    neutral_min = float(params.get("neutral_min", 0.75))
    score_mask = float(params.get("score_mask", 0.8))
    use_flags = bool(params.get("flags", True))
    have = _index(cands, "d11_pw_assign")
    for rel, text in ctx.files.items():
        ext = _suffix(rel)
        config_like = ext in CONFIG_EXT
        markup = ext in MARKUP_EXT
        spans = []
        for m in RE_ASSIGN_Q.finditer(text):
            spans.append((m.group("key"), m.start("val"), m.end("val")))
        if config_like:
            for m in RE_ASSIGN_U.finditer(text):
                s, e = m.start("val"), m.end("val")
                a, b = _clean_val(m.group("val"))
                spans.append((m.group("key"), s + a, s + b))
        if use_flags:
            for m in RE_FLAG.finditer(text):
                spans.append(("password", m.start("val"), m.end("val")))
        for key, s, e in spans:
            if e - s < 4:
                continue
            v = text[s:e]
            sc, cls = pw_shape(v)
            kc = key_class(key)
            need = {"auth": auth_min, "weak": weak_min, "neutral": neutral_min, "neg": 2.0}[kc]
            if markup and kc == "neutral":
                continue
            if sc >= need:
                _add(ctx, cands, have, rel, s, e, max(score_mask, sc) if kc != "neutral" else sc,
                     cls, "d11_pw_assign", key)
    return cands


COMMENT_TOKEN = {"complex_long": 0.72, "b64ish": 0.72, "hex": 0.7, "complex": 0.8}
TRIGGER_SKIP = {"hex", "b64ish", "keywalk"}
_TRIGGER_KW = ("pass", "pwd", "pw", "kennw", "cred", "login", "log in", "log-in", "sign in", "sign-in", "unlock",
               "secret", "zugang", "auth", "connect", "open_conn")


def _trigger_matches(text: str):
    """Same matches as TRIGGER.finditer (non-overlapping by start), found via str.find on the lowered text:
    a 25-way case-insensitive alternation is ~15 s on a 12 MB repo, this is well under a second."""
    low = text.lower()
    if len(low) != len(text):        # lower() changed the length (rare unicode): fall back
        yield from TRIGGER.finditer(text)
        return
    starts = set()
    for kw in _TRIGGER_KW:
        i = low.find(kw)
        while i >= 0:
            starts.add(i)
            i = low.find(kw, i + 1)
    last_end = -1
    for i in sorted(starts):
        if i < last_end:
            continue
        m = TRIGGER.match(text, i)
        if m:
            last_end = m.end()
            yield m


@register("d11_pw_trigger")
def d11_pw_trigger(ctx, cands, params):
    """params: window (100), quoted_min (0.45), bare_min (0.6), comment_bare_min (0.7), score (0.75)."""
    window = int(params.get("window", 100))
    quoted_min = float(params.get("quoted_min", 0.45))
    bare_min = float(params.get("bare_min", 0.6))
    comment_min = float(params.get("comment_bare_min", 0.7))
    score = float(params.get("score", 0.75))
    have = _index(cands, "d11_pw_trigger")
    for rel, text in ctx.files.items():
        for t in _trigger_matches(text):
            ls, le = ctx.line_bounds(rel, t.start())
            end = min(le, t.end() + window)
            seg = text[t.end():end]
            base = t.end()
            for m in RE_QUOTED.finditer(seg):
                v = m.group("val")
                sc, cls = pw_shape(v)
                if sc >= quoted_min and cls not in TRIGGER_SKIP:
                    _add(ctx, cands, have, rel, base + m.start("val"), base + m.end("val"), max(score, sc), cls,
                         "d11_pw_trigger")
            for m in RE_AFTER_WORD.finditer(seg):
                v = m.group("val")
                a, b = _clean_val(v)
                v2 = v[a:b]
                if len(v2) < 4:
                    continue
                sc, cls = pw_shape(v2)
                if sc >= bare_min and cls not in TRIGGER_SKIP:
                    _add(ctx, cands, have, rel, base + m.start("val") + a, base + m.start("val") + b,
                         max(score, sc), cls, "d11_pw_trigger")
        # comments with a random-looking token after a narrative marker (no trigger word needed)
        if comment_min <= 1.0:
            pos = 0
            for line in text.split("\n"):
                if RE_COMMENT_START.match(line):
                    for m in RE_AFTER_WORD.finditer(line):
                        v = m.group("val")
                        a, b = _clean_val(v)
                        v2 = v[a:b]
                        if len(v2) < 6:
                            continue
                        sc, cls = pw_shape(v2)
                        if cls in COMMENT_TOKEN and len(v2) >= 10:
                            sc = max(sc, COMMENT_TOKEN[cls])
                        if sc >= comment_min and cls != "keywalk":
                            s = pos + m.start("val") + a
                            _add(ctx, cands, have, rel, s, s + len(v2), sc, cls, "d11_pw_trigger")
                pos += len(line) + 1
    return cands


@register("d11_pw_literal")
def d11_pw_literal(ctx, cands, params):
    """Any quoted literal whose shape alone is a human password. params: min (0.85), classes (list)."""
    mn = float(params.get("min", 0.85))
    classes = set(params.get("classes", ["word_year", "name_digit_symbol", "leet", "keywalk"]))
    have = _index(cands, "d11_pw_literal")
    for rel, text in ctx.files.items():
        for m in RE_QUOTED.finditer(text):
            v = m.group("val")
            if v.isalpha() or v.isdigit() or v.isalnum() and v.islower() and not any(c.isdigit() for c in v[-4:]):
                continue
            sc, cls = pw_shape(v)
            if sc >= mn and cls in classes:
                _add(ctx, cands, have, rel, m.start("val"), m.end("val"), sc, cls, "d11_pw_literal")
        # markdown / prose: `user` / `password` pairs
        for m in re.finditer(r"`[^`\n]{1,40}`[^\S\n]*/[^\S\n]*`(?P<val>[^`\n\s]{4,72})`", text):
            v = m.group("val")
            sc, cls = pw_shape(v)
            if sc >= 0.45:
                _add(ctx, cands, have, rel, m.start("val"), m.end("val"), max(sc, 0.75), cls, "d11_pw_literal")
    return cands


# classes whose keyword_assign hits are mostly decoys on open (uuid and plain "word" are not: CredData fake
# passwords include random strings that look pronounceable, and UUID tokens)
RESCORE_CLASSES = ["ident", "envname", "path", "netloc", "number", "caps", "ref", "template", "header",
                   "camel", "snake"]


@register("d11_pw_rescore")
def d11_pw_rescore(ctx, cands, params):
    """Demote keyword/url candidates whose value is clearly not a secret by shape.
    params: sources (["keyword_assign"]), below (0.12), score (0.3)."""
    sources = set(params.get("sources", ["keyword_assign"]))
    below = float(params.get("below", 0.12))
    classes = set(params.get("classes", RESCORE_CLASSES))
    to = float(params.get("score", 0.3))
    for c in cands:
        if c.decision or not (set(c.sources) & sources):
            continue
        if any(s.startswith("d11_") for s in c.sources):
            continue
        sc, cls = pw_shape(c.value)
        if sc <= below and cls in classes:
            c.score = min(c.score, to)
            c.features["pw_shape"] = cls
    return cands
