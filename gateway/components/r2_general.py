"""R2-03: generalisation generators. Each one handles a whole CLASS of disguise generically, so that values the
round-1 detectors already judge correctly are also found when they wear a different syntax.

The key/value judgement is always the one the config parsers already use (d08 `key_class` + value tests,
d11 `pw_shape`); these generators only find the (key, value, fragments) triples that the line-based
detectors cannot see.

  r2g_lexicon     credential vocabulary of other languages (Passwort, Kennwort, hasło, contraseña, senha,
                  wachtwoord, lösenord, salasana, heslo, jelszó, ...): keys are translated to English before
                  `key_class`; prose lines ("<word> ... : <value>", "<word> lautet `<value>`", "user / value")
                  give the first password-shaped token after the word.
  r2g_multiline   values written over several physical lines: backslash continuations (shell, .properties,
                  YAML double-quoted, any language), open quotes closed on a later line, YAML block scalars
                  (| > |- >-), triple-quoted strings (TOML/Python), parenthesised implicit concatenation.
                  The joined value is judged with the key of the first line; every fragment is masked, one group.
  r2g_envdefault  a default inside a variable reference or env lookup: ${NAME:-v} ${NAME:=v} ${NAME-v}
                  ${NAME:v} (shell, compose, Spring), getenv/env(...)("NAME", "v") of any function name,
                  `env.NAME || "v"`, `?? "v"`, `or "v"`. Judged with the variable name and the enclosing key.
  r2g_tuple       string elements of arrays (any nesting, inline or multi-line) under a credential-ish key
                  (logins, credentials, accounts, users, passwords, ...): password-shaped elements only.
  r2g_deobf       a literal passed through a reversible transform: rot13 / caesar / reverse / base64 / hex /
                  percent decoding, named by the function (`unrot(..)`, `codecs.decode(.., "rot_13")`,
                  `reverse(..)`) or by a shell pipe (`| rev`, `| tr SET1 SET2` with the sets expanded and applied,
                  `| base64 -d`, `| xxd -r -p`). The decoded value must look like a secret (prose is rejected).
  r2g_alias       YAML anchors: an anchored scalar inherits the semantics of every key that aliases it.
  r2g_conn        connection-string credentials outside URL userinfo with a user: `scheme://:pw@host`,
                  `user/pw@//host` and `user/pw@host:port` (Oracle/SQL*Plus style), pgpass lines
                  `host:port:db:user:pw` in any file.

Standard library only; no values, file names or repo ids from the benchmarks.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import urllib.parse

from gateway.registry import register
from gateway.components import d08_config_parsers as d08
from gateway.components import d11_password_shape as d11

# ------------------------------------------------------------------ vocabulary (translations, written by hand)

FOREIGN = {
    # password
    "passwort": "password", "kennwort": "password", "haslo": "password", "hasło": "password",
    "losung": "password", "losungswort": "password", "contrasena": "password", "contraseña": "password",
    "senha": "password", "motdepasse": "password", "mdp": "password", "wachtwoord": "password",
    "losenord": "password", "lösenord": "password", "salasana": "password", "heslo": "password",
    "jelszo": "password", "jelszó": "password", "geslo": "password", "lozinka": "password",
    "passord": "password", "adgangskode": "password", "kodeord": "password", "sifre": "password",
    "şifre": "password", "parool": "password", "salasona": "password", "salasõna": "password",
    "slaptazodis": "password", "slaptažodis": "password", "contrasenya": "password", "pasahitza": "password",
    "katalaluan": "password", "matkhau": "password", "пароль": "password", "密码": "password", "密碼": "password",
    "パスワード": "password", "비밀번호": "password", "κωδικός": "password", "mot de passe": "password",
    "mot_de_passe": "password", "codice segreto": "password", "palavra-passe": "password",
    # secret
    "geheimnis": "secret", "geheim": "secret", "segreto": "secret", "secreto": "secret", "segredo": "secret",
    "sekret": "secret", "salaisuus": "secret", "hemlighet": "secret", "hemmelighed": "secret",
    "hemmelighet": "secret", "секрет": "secret",
    # key
    "schluessel": "key", "schlüssel": "key", "chiave": "key", "sleutel": "key", "nyckel": "key", "nøgle": "key",
    "nokkel": "key", "nøkkel": "key", "avain": "key", "klucz": "key", "kulcs": "key", "ключ": "key",
    # token / credentials
    "jeton": "token", "jetón": "token", "gettone": "token", "zugangsdaten": "credentials",
    "anmeldedaten": "credentials", "credenciales": "credentials", "identifiants": "credentials",
    "credenziali": "credentials", "toegangscode": "password", "zugangscode": "password",
}
# long foreign password words that also occur inside compounds (datenbankpasswort, dbkennwort)
FOREIGN_SUBSTR = ("motdepasse", "passwort", "kennwort", "contrasena", "contraseña", "wachtwoord", "salasana", "losenord",
                  "lösenord", "adgangskode", "losungswort", "jelszo", "jelszó", "haslo", "hasło")
# prose words that introduce access data ("Zugang: user / pw"); only with a strong password shape
ACCESS_WORDS = ("zugang", "zugriff", "acceso", "accès", "acces", "accesso", "dostęp", "dostep", "toegang",
                "åtkomst", "adgang", "login", "anmeldung", "credentials", "creds", "zugangsdaten", "log in", "log-in",
                "sign in", "sign-in", "signin", "einloggen", "anmelden", "connexion", "iniciar sesión")

_TOK_SPLIT = re.compile(r"[^0-9A-Za-zÀ-ɏͰ-ϿЀ-ӿ぀-ヿ一-鿿가-힯]+")


def _tokens(key: str) -> list:
    k = re.sub(r"([a-z0-9äöüß])([A-ZÄÖÜ])", r"\1_\2", key)
    k = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", k)
    return [t for t in _TOK_SPLIT.split(k.lower()) if t]


def translate_key(key: str) -> str:
    """'DB_KENNWORT' -> 'db_password', 'HASLO' -> 'password'; English keys are returned unchanged."""
    out = []
    for t in _tokens(key):
        if t in FOREIGN:
            out.append(FOREIGN[t])
            continue
        hit = next((s for s in FOREIGN_SUBSTR if s in t and t != s), None)
        out.append("password" if hit else t)
    joined = "_".join(out)
    flat = joined.replace("_", "")
    if "motdepasse" in flat or "palavrapasse" in flat:     # multi-word terms split by the tokenizer
        joined += "_password"
    return joined


def has_foreign(key: str) -> bool:
    return translate_key(key) != "_".join(_tokens(key))


def kclass(*keys) -> str:
    """Best d08 key class over several keys (variable name, enclosing key, alias keys)."""
    order = {"strong": 4, "strong_gen": 3, "key": 2, "neutral": 1}
    best = "neutral"
    for k in keys:
        if not k:
            continue
        c = d08.key_class("", translate_key(k))
        if c == "neg":
            continue
        if order.get(c, 0) > order.get(best, 0):
            best = c
    return best


def judge(cls: str, v: str) -> float:
    """Score of value v under a key of class cls (0 = not a secret)."""
    if not v or "\n" in v or len(v) > 600:
        return 0.0
    if d11.RE_PLACEHOLDER_WORD.match(v) or d11.RE_TEMPLATE.search(v) or self_described(v):
        return 0.0
    if v[0] in "+&|" or any(c in v for c in "[](){}<>`") or re.search(r"\$[{(]|^\$[A-Za-z_]", v):
        return 0.0
    if cls == "strong":
        return 0.85 if d08.strong_value_ok(v) and not _wordish_ref(v) else 0.0
    if cls == "strong_gen":
        return 0.85 if d08.machine_value_ok(v) else 0.0
    if cls == "key":
        return 0.8 if d08.key_value_ok(v) else 0.0
    return 0.6 if d08.random_looking(v) else 0.0


RE_SELF_DESCRIBED = re.compile(
    r"(?i)(?:^|[^a-z])(?:change[_\-.]?me|changeit|insecure|not[_\-.]?(?:a[_\-.]?)?(?:real|secret|used)|placeholder|"
    r"dummy|example|sample|fake|replace[_\-.]?(?:me|this|with)|your[_\-.]|redacted|do[_\-.]?not[_\-.]?use|"
    r"for[_\-.]?testing|test[_\-.]?only|dev[_\-.]?only|local[_\-.]?only)(?:$|[^a-z])")


def self_described(v: str) -> bool:
    """A value that says it is not a real secret (dev-insecure-change-me, replace-with-your-key)."""
    return bool(RE_SELF_DESCRIBED.search(v))


def low_diversity(v: str) -> bool:
    """ghp_xxxxxxxx, glpat-XXXXXXXX, sk_live_00000000, ********: the body after a short prefix repeats 1-2 chars."""
    body = re.sub(r"^[A-Za-z]{2,10}(?:[_\-][A-Za-z]{2,8}){0,2}[_\-]", "", v)
    return len(body) >= 8 and len(set(body.lower())) <= 2


def strong_shape(v: str) -> bool:
    """Generated or deliberately complex: random-looking, a long machine token, or letters+digits+symbol."""
    if d08.random_looking(v) or (len(v) >= 20 and d08.machine_value_ok(v)):
        return True
    return len(v) >= 8 and any(c in _PW_SYM for c in v) and any(c.isdigit() for c in v) \
        and sum(c.isalpha() for c in v) >= 3


def _wordish_ref(v: str) -> bool:
    """changeme / secret / password and other names of secrets instead of secrets."""
    return bool(re.fullmatch(r"(?i)[a-z]+", v)) and len(v) < 6


_PW_SYM = "!@#$%^&*?+=~"
RE_ID_WORD = re.compile(r"^[a-z]+(?:[_\-.][a-z]+)*\d{0,2}$")


def pwish(tok: str, strong: bool = False) -> bool:
    """Password-shaped token (prose, tuples, decoded text): letters plus digits/symbols, not a name or address."""
    n = len(tok)
    if n < 6 or n > 64 or any(c.isspace() for c in tok):
        return False
    if "://" in tok or "/" in tok or "\\" in tok or tok.startswith(("$", "{", "<", "%", "-")):
        return False
    if d08.HOSTNAME_RE.match(tok) or d11.RE_IP.match(tok) or d11.RE_EMAIL.match(tok):
        return False
    if d08.VERSION_RE.match(tok) or d08.DATE_RE.match(tok) or d08.UUID_RE.match(tok):
        return False
    if RE_ID_WORD.match(tok) or d08.ENV_NAME_RE.match(tok) or d11.RE_DOTTED_ID.match(tok):
        return False
    if tok[0] in "=&|" or any(c in tok for c in "<>(){}[]\"'`,;"):
        return False
    letters = sum(c.isalpha() for c in tok)
    digits = sum(c.isdigit() for c in tok)
    syms = sum(c in _PW_SYM for c in tok)
    if letters < 3:
        return False
    if strong:
        mixed = any(c.isupper() for c in tok) and any(c.islower() for c in tok)
        return digits >= 1 and (syms >= 1 or (mixed and n >= 10))
    if re.search(r"\$[A-Za-z_{(]", tok):
        return False
    if digits == 0 and not (n >= 10 and syms >= 1 and any(c.isupper() for c in tok)
                            and any(c.islower() for c in tok)):
        return False
    return True


def _mask_frag(ctx, cands, rel, s, e, kind, score, source, group=""):
    if e - s < 1:
        return
    text = ctx.files[rel]
    if "\n" in text[s:e]:
        return
    c = ctx.candidate(rel, s, e, kind=kind, score=score, source=source)
    if group:
        c.group = group
    cands.append(c)


def _kind(cls: str) -> str:
    return {"strong": "password", "strong_gen": "secret", "key": "secret"}.get(cls, "secret")


def _line_starts(text: str) -> list:
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return starts


# ------------------------------------------------------------------ r2g_lexicon

_FOREIGN_ALT = "|".join(sorted({re.escape(w) for w in list(FOREIGN) + list(FOREIGN_SUBSTR)}, key=len, reverse=True))
RE_FOREIGN_WORD = re.compile(rf"(?i)({_FOREIGN_ALT})")
RE_ASSIGN_AT = re.compile(r"""\s*["']?\s*(?:=>|->|:=|=|:)\s*(?P<q>["'`]?)""")
RE_ACCESS = re.compile(r"(?i)(?<![\w])(?:" + "|".join(re.escape(w) for w in ACCESS_WORDS) + r")(?=[\s:)\]])")
_IDCH = r"[\w.\-À-ɏ]"


DOC_EXT = {".md", ".txt", ".rst", ".adoc", ".markdown", ".org", ".wiki", ""}
LEX_WORDS = tuple(sorted(set(list(FOREIGN) + list(FOREIGN_SUBSTR))))


def _word_lines(text: str, low: str, words) -> list:
    """Start offsets of the lines that contain any of the words (case-insensitive; str.find, no regex)."""
    out = set()
    for w in words:
        i = low.find(w)
        while i >= 0:
            ls = text.rfind("\n", 0, i) + 1
            out.add(ls)
            le = text.find("\n", i)
            if le < 0:
                break
            i = low.find(w, le)
    return sorted(out)


@register("r2g_lexicon")
def r2g_lexicon(ctx, cands, params):
    window = int(params.get("window", 120))
    prose = bool(params.get("prose", True))
    for rel, text in ctx.files.items():
        low = text.lower()
        if len(low) != len(text):
            low = "".join(ch if len(ch.lower()) != 1 else ch.lower() for ch in text)
        hits = {ls: None for ls in _word_lines(text, low, LEX_WORDS)}
        access = set()
        if prose:
            doc = d08.suffix(rel) in DOC_EXT
            for ls in _word_lines(text, low, ACCESS_WORDS):
                if ls in hits:
                    continue
                le = text.find("\n", ls)
                le = len(text) if le < 0 else le
                if doc or d11.RE_COMMENT_START.match(text[ls:le]):
                    access.add(ls)
        for ls in sorted(set(hits) | access):
            le = text.find("\n", ls)
            le = len(text) if le < 0 else le
            line = text[ls:le]
            if len(line) > 2000:
                continue
            done_to = -1
            if ls in hits:
                done_to = _lexicon_line(ctx, cands, rel, ls, line, window, prose)
            if ls in access and done_to < 0:
                for m in RE_ACCESS.finditer(line):
                    hit = _pair_value(line, m.end(), window) or _prose_value(line, m.end(), window, strong=True)
                    if hit:
                        _mask_frag(ctx, cands, rel, ls + hit[0], ls + hit[1], "password", 0.75, "r2g_lexicon")
                        break
    return cands


def _lexicon_line(ctx, cands, rel, ls, line, window, prose):
    done_to = -1
    for m in RE_FOREIGN_WORD.finditer(line):
        if m.start() < done_to:
            continue
        # expand to the identifier that contains the word
        a = m.start()
        while a > 0 and re.match(_IDCH, line[a - 1]):
            a -= 1
        b = m.end()
        while b < len(line) and re.match(_IDCH, line[b]):
            b += 1
        key = line[a:b].strip(".-")
        if not has_foreign(key):
            continue
        am = RE_ASSIGN_AT.match(line, b)
        if am and not (line[b:am.end()].strip() == ":" and line[am.end():am.end() + 1] == " "
                       and _looks_prose(line, a)):
            vs = am.end()
            q = am.group("q")
            if q:
                ve = line.find(q, vs)
                if ve < 0:
                    continue
            else:
                mm = re.match(r"[^\s,;\"'`]+", line[vs:])
                if not mm:
                    continue
                ve = vs + mm.end()
            v = line[vs:ve]
            sc = judge(kclass(key), v)
            if sc >= 0.7:
                _mask_frag(ctx, cands, rel, ls + vs, ls + ve, "password", sc, "r2g_lexicon")
                done_to = ve
            continue
        if prose and FOREIGN.get(m.group(1).lower(), "password") == "password":
            hit = _prose_value(line, b, window, strong=False)
            if hit:
                _mask_frag(ctx, cands, rel, ls + hit[0], ls + hit[1], "password", 0.8, "r2g_lexicon")
                done_to = hit[1]
    return done_to


def _looks_prose(line: str, a: int) -> bool:
    """'Kennwort: x' in a sentence is prose (handled by the prose path, which skips non-password words)."""
    before = line[:a]
    return bool(re.search(r"[A-Za-zÄÖÜäöü]{2,}\s+$", before))


RE_PROSE_TOK = re.compile(r"`([^`\s]{4,80})`|\"([^\"\s]{4,80})\"|'([^'\s]{4,80})'|(\S+)")


RE_PAIR = re.compile(r"""(?P<qa>[`'"])(?P<u>[^`'"\s]{2,40})(?P=qa)\s*(?:/|:|,|with|mit|con|avec)\s*(?P<qb>[`'"])(?P<p>[^`'"\s]{4,80})(?P=qb)""")


def _pair_value(line: str, start: int, window: int):
    """`user` / `secret` (or with / mit / con / avec) after an access word: the second element."""
    m = RE_PAIR.search(line, start, min(len(line), start + window))
    if not m:
        return None
    p, u = m.group("p"), m.group("u")
    if p == u or d11.RE_PLACEHOLDER_WORD.match(p) or self_described(p) or "://" in p or "/" in p:
        return None
    if d11.RE_HOSTLIKE.match(p) or d11.RE_EMAIL.match(p) or d11.RE_IP.match(p):
        return None
    if len(p) < 6 or re.fullmatch(r"[a-z]+", p) or RE_ID_WORD.match(p) and not re.search(r"[._]", p):
        return None
    return m.start("p"), m.end("p")


def _prose_value(line: str, start: int, window: int, strong: bool):
    if start < len(line) and line[start] not in " \t:)]`'\"":
        return None
    seg_end = min(len(line), start + window)
    for m in RE_PROSE_TOK.finditer(line, start, seg_end):
        gi = next(i for i in range(1, 5) if m.group(i) is not None)
        s, e = m.start(gi), m.end(gi)
        if gi == 4:   # bare token: strip brackets and trailing sentence punctuation
            while s < e and line[s] in "([{<\"'`":
                s += 1
            while e > s and line[e - 1] in ")]}>,;:\"'`":
                e -= 1
            if e > s and line[e - 1] == "." and not re.search(r"[!@#$%^&*?+=~]\.$", line[s:e]):
                e -= 1
        tok = line[s:e]
        if pwish(tok, strong=strong):
            return s, e
    return None


# ------------------------------------------------------------------ r2g_multiline

RE_KV_OPEN = re.compile(
    r"""^(?P<pre>\s*(?:export\s+|set\s+|declare\s+(?:-\w+\s+)?|readonly\s+|const\s+|var\s+|let\s+|val\s+)?"""
    r"""["']?(?P<key>[A-Za-z_$@][\w.\-$@]{0,80})["']?\s*(?::=|=|:)\s*)(?P<q>["']?)""")
RE_BLOCK = re.compile(r"^(?P<ind>\s*)(?:-\s+)?(?P<key>[\w.\-\"']+)\s*:\s*[|>][-+]?\d?\s*(?:#.*)?$")
RE_TRIPLE = re.compile(r"""^\s*(?P<key>[A-Za-z_][\w.\-]*)\s*(?:=|:)\s*(?:[rbuRBU]{0,2})(?P<q>\"\"\"|''')(?P<rest>.*)$""")
RE_PAREN = re.compile(r"""^\s*(?:(?:export|const|var|let|val|final|static|private|public)\s+)*"""
                      r"""(?P<key>[A-Za-z_$][\w.$]*)\s*(?::\s*[\w.\[\]]+\s*)?=\s*\(\s*$""")
RE_STRLIT_LINE = re.compile(r"""^\s*\+?\s*(?P<q>["'])(?P<v>[^"'\\\n]*)(?P=q)\s*\+?\s*,?\s*$""")


def _frag_ok(f: str) -> bool:
    """One piece of a value split over lines: a bare token (no quotes, separators, spaces, URLs)."""
    return bool(f) and not any(c in f for c in " \t\"'`=;,") and "://" not in f


def _ends_with_escape(s: str) -> bool:
    n = len(s) - len(s.rstrip("\\"))
    return n % 2 == 1


@register("r2g_multiline")
def r2g_multiline(ctx, cands, params):
    max_lines = int(params.get("max_lines", 6))
    for rel, text in ctx.files.items():
        if "\\\n" not in text and "|" not in text and ">" not in text and '"""' not in text \
                and "'''" not in text and "(" not in text and '"' not in text:
            continue
        lines = text.split("\n")
        starts = _line_starts(text)
        i = 0
        while i < len(lines):
            line = lines[i]
            r = line.rstrip()
            used = 0
            if r.endswith("\\") or line.count('"') % 2 == 1 or line.count("'") % 2 == 1:
                used = _try_continuation(ctx, cands, rel, lines, starts, i, max_lines)
            if not used and (r[-3:].rstrip("-+0123456789").endswith(("|", ">")) or "#" in r and ("|" in r or ">" in r)):
                used = _try_block(ctx, cands, rel, lines, starts, i, max_lines)
            if not used and ('"""' in line or "'''" in line):
                used = _try_triple(ctx, cands, rel, lines, starts, i, max_lines)
            if not used and r.endswith("("):
                used = _try_paren(ctx, cands, rel, lines, starts, i, max_lines)
            i += max(1, used or 1)
            del line
    return cands


def _emit(ctx, cands, rel, key, frags, source="r2g_multiline", extra_keys=()):
    """frags: list of (abs_start, abs_end). Judge the joined value; mask all fragments as one group."""
    text = ctx.files[rel]
    frags = [(s, e) for s, e in frags if e > s]
    if len(frags) < 1:
        return False
    v = "".join(text[s:e] for s, e in frags)
    cls = kclass(key, *extra_keys)
    sc = judge(cls, v)
    if sc < 0.7:
        return False
    g = f"r2g:{rel}:{frags[0][0]}"
    for s, e in frags:
        _mask_frag(ctx, cands, rel, s, e, _kind(cls), sc, source, group=g)
    return True


def _try_continuation(ctx, cands, rel, lines, starts, i, max_lines):
    line = lines[i]
    m = RE_KV_OPEN.match(line)
    if not m:
        return 0
    q = m.group("q")
    vs = m.end()
    body = line[vs:]
    if q:
        if q in body:           # closed on this line
            return 0
        cont = _ends_with_escape(body)
        first = body[:-1] if cont else body
    else:
        if not _ends_with_escape(body):
            return 0
        first = body[:-1]
    if not _frag_ok(first) or len(first) > 400:
        return 0
    frags = [(starts[i] + vs, starts[i] + vs + len(first))]
    j = i + 1
    closed = False
    while j < len(lines) and j - i <= max_lines:
        ln = lines[j]
        lead = len(ln) - len(ln.lstrip())
        content = ln[lead:]
        if q:
            k = content.find(q)
            if k >= 0:
                frag = content[:k]
                if frag and not _frag_ok(frag):
                    return 0
                frags.append((starts[j] + lead, starts[j] + lead + len(frag)))
                closed = True
                break
            cont = _ends_with_escape(content)
            frag = content[:-1] if cont else content
        else:
            cont = _ends_with_escape(content)
            frag = (content[:-1] if cont else content).rstrip()
        if not frag or not _frag_ok(frag):
            return 0
        frags.append((starts[j] + lead, starts[j] + lead + len(frag)))
        if not q and not cont:
            closed = True
            break
        j += 1
    if not closed:
        return 0
    _emit(ctx, cands, rel, m.group("key"), frags)
    return j - i + 1


def _try_block(ctx, cands, rel, lines, starts, i, max_lines):
    m = RE_BLOCK.match(lines[i])
    if not m:
        return 0
    ind = len(m.group("ind"))
    frags = []
    j = i + 1
    while j < len(lines):
        ln = lines[j]
        if not ln.strip():
            if frags:
                break
            j += 1
            continue
        lead = len(ln) - len(ln.lstrip())
        if lead <= ind:
            break
        content = ln[lead:].rstrip()
        if " " in content or "\t" in content:
            return 0
        frags.append((starts[j] + lead, starts[j] + lead + len(content)))
        j += 1
        if len(frags) > 3:
            return 0
    if not frags:
        return 0
    _emit(ctx, cands, rel, m.group("key").strip("\"'"), frags)
    return j - i


def _try_triple(ctx, cands, rel, lines, starts, i, max_lines):
    m = RE_TRIPLE.match(lines[i])
    if not m:
        return 0
    q = m.group("q")
    rest = m.group("rest")
    if q in rest:
        return 0
    frags = []
    if rest.strip():
        if " " in rest.strip():
            return 0
        rs = lines[i].index(rest, m.start("rest"))
        r = rest[:-1] if _ends_with_escape(rest) else rest
        frags.append((starts[i] + rs, starts[i] + rs + len(r.rstrip())))
    j = i + 1
    while j < len(lines) and j - i <= max_lines:
        ln = lines[j]
        lead = len(ln) - len(ln.lstrip())
        content = ln[lead:]
        k = content.find(q)
        frag = content[:k] if k >= 0 else content
        if _ends_with_escape(frag):
            frag = frag[:-1]
        frag = frag.rstrip()
        if " " in frag:
            return 0
        if frag:
            frags.append((starts[j] + lead, starts[j] + lead + len(frag)))
        if k >= 0:
            break
        j += 1
    else:
        return 0
    if not frags or len(frags) > 3:
        return 0
    _emit(ctx, cands, rel, m.group("key"), frags)
    return j - i + 1


def _try_paren(ctx, cands, rel, lines, starts, i, max_lines):
    m = RE_PAREN.match(lines[i])
    if not m:
        return 0
    frags = []
    j = i + 1
    while j < len(lines) and j - i <= max_lines + 2:
        ln = lines[j]
        if ln.strip().startswith(")"):
            break
        sm = RE_STRLIT_LINE.match(ln)
        if not sm:
            return 0
        frags.append((starts[j] + sm.start("v"), starts[j] + sm.end("v")))
        j += 1
    else:
        return 0
    if len(frags) < 2 or len(frags) > 3:
        return 0
    _emit(ctx, cands, rel, m.group("key"), frags)
    return j - i + 1


# ------------------------------------------------------------------ r2g_envdefault

RE_VAR_DEFAULT = re.compile(r"\$\{(?P<name>[A-Za-z_][\w.\-]*)(?P<op>:-|:=|:\+|-|=|:)(?P<val>(?!\$\{)[^}\s\"']{1,300})\}")
RE_ENV_CALL = re.compile(r"""\b(?:\w+\.)*(?![Ss]et|SET|[Pp]ut|PUT|[Uu]n[Ss]et)(?:\w*(?:[Ee]nv|ENV|[Gg]et|[Ff]etch|[Dd]efault|[Ll]ookup)\w*|\w+Or|\w+_or)\(\s*(?P<q1>["'])(?P<name>[A-Z][A-Z0-9_]{2,80})(?P=q1)\s*,\s*"""
                         r"""(?P<q>["'])(?P<val>[^"'\\\n]{1,300})(?P=q)\s*\)""")
RE_ENV_OR = re.compile(r"""(?:env|environ|ENV|getenv)[\w.\[\]"'()]*?(?P<name>[A-Z][A-Z0-9_]{2,80})["'\])]*\s*"""
                       r"""(?:\|\||\?\?|\bor\b|\?:)\s*(?P<q>["'])(?P<val>[^"'\\\n]{1,300})(?P=q)""")
RE_LINE_KEY = re.compile(r"""(?P<key>[A-Za-z_][\w.\-]*)["']?\s*(?::=|=|:)\s*["']?[^=:]*$""")


@register("r2g_envdefault")
def r2g_envdefault(ctx, cands, params):
    for rel, text in ctx.files.items():
        if "${" not in text and "env" not in text.lower() and "(" not in text:
            continue
        for rx in (RE_VAR_DEFAULT, RE_ENV_CALL, RE_ENV_OR):
            for m in rx.finditer(text):
                if rx is RE_VAR_DEFAULT and m.group("op") == ":+":
                    continue
                v = m.group("val")
                if rx is RE_VAR_DEFAULT and m.group("op") == ":" and re.match(r"^-", v):
                    continue
                ls = text.rfind("\n", 0, m.start()) + 1
                before = text[ls:m.start()]
                km = RE_LINE_KEY.search(before)
                outer = km.group("key") if km else ""
                cls = kclass(m.group("name"), outer)
                sc = judge(cls, v)
                if rx is RE_VAR_DEFAULT and sc >= 0.7 and not strong_shape(v):
                    sc = 0.0
                if sc >= 0.7:
                    _mask_frag(ctx, cands, rel, m.start("val"), m.end("val"), _kind(cls), sc, "r2g_envdefault")
    return cands


# ------------------------------------------------------------------ r2g_tuple

TUPLE_KEYS = {"login", "logins", "credential", "credentials", "creds", "cred", "account", "accounts", "user",
              "users", "auth", "password", "passwords", "secret", "secrets", "pw", "pwd", "passwd", "logon",
              "logons", "userpass", "basicauth", "htpasswd"}
RE_ARRAY_OPEN = re.compile(r"""[=:][ \t]*(?=\[)""")
RE_KEY_BEFORE = re.compile(r"""(?P<key>[A-Za-z_][\w.\-]*)["']?[ \t]*$""")
RE_ELEM = re.compile(r"""(?P<q>["'])(?P<v>[^"'\\\n]{1,100})(?P=q)|(?<=[\[,])\s*(?P<b>[^\s,\[\]"'{}#]+)\s*(?=[,\]])""")


@register("r2g_tuple")
def r2g_tuple(ctx, cands, params):
    max_chars = int(params.get("max_chars", 3000))
    for rel, text in ctx.files.items():
        if "[" not in text:
            continue
        for m0 in RE_ARRAY_OPEN.finditer(text):
            ls = text.rfind("\n", 0, m0.start()) + 1
            km = RE_KEY_BEFORE.search(text, max(ls, m0.start() - 120), m0.start())
            if not km:
                continue
            toks = _tokens(translate_key(km.group("key")))
            if not toks or not (set(toks) & TUPLE_KEYS):
                continue
            m = m0
            a = m.end()
            depth = 0
            k = a
            lim = min(len(text), a + max_chars)
            while k < lim:
                ch = text[k]
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        break
                elif ch in "\"'":
                    e = text.find(ch, k + 1)
                    if e < 0 or "\n" in text[k:e]:
                        break
                    k = e
                k += 1
            if depth != 0:
                continue
            body_s, body_e = a, k + 1
            if "{" in text[body_s:body_e] or kclass(km.group("key")) == "neutral" and \
                    d08.key_class("", translate_key(km.group("key"))) == "neg":
                continue
            for em in RE_ELEM.finditer(text, body_s, body_e):
                g = "v" if em.group("v") is not None else "b"
                v = em.group(g)
                if v is None:
                    continue
                if pwish(v):
                    _mask_frag(ctx, cands, rel, em.start(g), em.end(g), "password", 0.8, "r2g_tuple")
    return cands


# ------------------------------------------------------------------ r2g_deobf

def _rot13(s: str) -> str:
    return codecs.encode(s, "rot_13")


def _b64(s: str):
    try:
        raw = base64.b64decode(s.replace("-", "+").replace("_", "/") + "=" * (-len(s) % 4), validate=True)
        return raw.decode("utf-8")
    except Exception:  # noqa: BLE001
        return None


def _hex(s: str):
    try:
        return binascii.unhexlify(s).decode("utf-8")
    except Exception:  # noqa: BLE001
        return None


def _pct(s: str):
    if "%" not in s:
        return None
    try:
        return urllib.parse.unquote(s, errors="strict")
    except Exception:  # noqa: BLE001
        return None


def _tr_expand(spec: str):
    out = []
    i = 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            a, b = ord(spec[i]), ord(spec[i + 2])
            if a > b or b - a > 200:
                return None
            out.extend(chr(c) for c in range(a, b + 1))
            i += 3
        else:
            out.append(spec[i])
            i += 1
    return "".join(out)


def _tr(s: str, set1: str, set2: str):
    a, b = _tr_expand(set1), _tr_expand(set2)
    if not a or not b:
        return None
    if len(b) < len(a):
        b = b + b[-1] * (len(a) - len(b))
    return s.translate(str.maketrans(a, b[:len(a)]))


def _fn_transforms(fn: str, arg: str):
    f = fn.lower().split(".")[-1]
    full = fn.lower()
    a = (arg or "").lower().replace("-", "_")
    if "rot13" in full or "rot_13" in full or "unrot" in full or "caesar" in full or a in ("rot13", "rot_13"):
        return [_rot13]
    if f in ("reverse", "reversed", "rev", "strrev", "unreverse", "flip", "reversestring", "reverse_string"):
        return [lambda s: s[::-1]]
    if f in ("b64decode", "urlsafe_b64decode", "atob", "frombase64string", "base64_decode", "decodebase64",
             "b64d", "decode64", "base64decode"):
        return [_b64]
    if f in ("unhexlify", "fromhex", "hex2bin", "hexdecode", "decodehex", "a2b_hex", "decode_hex"):
        return [_hex]
    if f in ("unquote", "unquote_plus", "decodeuricomponent", "decodeuri", "urldecode", "rawurldecode",
             "unescape", "querydecode"):
        return [_pct]
    if any(w in full for w in ("deobf", "unscramble", "descramble", "unmask", "reveal", "unobfusc", "dec0de")):
        return [_rot13, lambda s: s[::-1], _b64, _hex]
    return []


RE_FN_BEFORE = re.compile(r"""(?P<fn>[A-Za-z_$][\w.$]*)$""")
RE_CALL_LIT = re.compile(r"""\(\s*(?P<q>["'`])(?P<val>[^"'`\\\n]{4,300})(?P=q)"""
                         r"""(?:\s*,\s*(?P<q2>["'])(?P<arg>[^"'\n]{1,24})(?P=q2))?\s*\)""")
RE_PIPE_SRC = re.compile(r"""(?:printf\s+(?:'%s'|"%s")\s+|echo\s+(?:-[neE]+\s+)*|<<<\s*)(?P<q>['"])(?P<val>[^'"\n]{4,300})(?P=q)""")
RE_PIPE_CMD = re.compile(r"""\s*\|\s*(?P<cmd>rev\b|tr\s+(?P<s1>'[^'\n]+'|"[^"\n]+"|[^\s|)]+)\s+(?P<s2>'[^'\n]+'|"[^"\n]+"|[^\s|)]+)|"""
                         r"""base64\s+(?:-d|--decode|-D)\b|openssl\s+(?:base64|enc\s+-base64)\s+-d\b|"""
                         r"""xxd\s+(?:-r\s+-p|-p\s+-r|-rp|-pr)\b)""")


def _pipe_apply(m, v):
    cmd = m.group("cmd")
    if v is None:
        return None
    if cmd.startswith("rev"):
        return v[::-1]
    if cmd.startswith("tr"):
        return _tr(v, m.group("s1").strip("'\""), m.group("s2").strip("'\""))
    if cmd.startswith("xxd"):
        return _hex(v)
    return _b64(v)


RE_ASSIGN_NAME = re.compile(r"""(?P<key>[A-Za-z_$][\w.$\-]*)["'\]]?\s*(?::=|=|:|=>)\s*[^=]*$""")


def _decoded_secret(cls: str, dec: str, depth: int = 1) -> float:
    if dec is not None and depth < 3 and len(dec) >= 8:
        for g in (_b64, _hex, _pct):
            inner = g(dec) if re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}|[0-9a-fA-F]+|.*%[0-9A-Fa-f]{2}.*", dec) else None
            if inner and inner != dec and len(inner) >= 6 and all(32 < ord(c) < 127 for c in inner):
                sc = _decoded_secret(cls, inner, depth + 1)
                if sc >= 0.7:
                    return sc
    if dec is None or not dec or "\n" in dec or len(dec) > 300:
        return 0.0
    if sum(1 for c in dec if not c.isprintable()) or len(dec.split()) > 1:
        return 0.0
    sc = judge(cls, dec) if cls != "neutral" else 0.0
    if sc >= 0.7:
        return 0.85
    if pwish(dec) or d08.random_looking(dec) or d08.machine_value_ok(dec) and len(dec) >= 12 \
            and sum(bool(re.search(p, dec)) for p in (r"[a-z]", r"[A-Z]", r"\d")) >= 2:
        return 0.8
    return 0.0


@register("r2g_deobf")
def r2g_deobf(ctx, cands, params):
    for rel, text in ctx.files.items():
        for m in RE_CALL_LIT.finditer(text):
            fm = RE_FN_BEFORE.search(text, max(0, m.start() - 80), m.start())
            if not fm:
                continue
            fns = _fn_transforms(fm.group("fn"), m.group("arg"))
            if not fns:
                continue
            ls = text.rfind("\n", 0, fm.start()) + 1
            km = RE_ASSIGN_NAME.search(text[ls:fm.start()])
            cls = kclass(km.group("key")) if km else "neutral"
            v = m.group("val")
            best = max((_decoded_secret(cls, f(v)) for f in fns), default=0.0)
            if best >= 0.7:
                _mask_frag(ctx, cands, rel, m.start("val"), m.end("val"), _kind(cls), best, "r2g_deobf")
        if "|" not in text:
            continue
        for m in RE_PIPE_SRC.finditer(text):
            # a chain of decoding commands: | rev | base64 -d | tr ... (applied in order)
            dec = m.group("val")
            k = m.end()
            n = 0
            while n < 4:
                cm = RE_PIPE_CMD.match(text, k)
                if not cm:
                    break
                dec = _pipe_apply(cm, dec)
                k = cm.end()
                n += 1
            if n == 0:
                continue
            ls = text.rfind("\n", 0, m.start()) + 1
            km = RE_ASSIGN_NAME.search(text[ls:m.start()])
            cls = kclass(km.group("key")) if km else "neutral"
            sc = _decoded_secret(cls, dec)
            if sc >= 0.7:
                _mask_frag(ctx, cands, rel, m.start("val"), m.end("val"), _kind(cls), sc, "r2g_deobf")
    return cands


# ------------------------------------------------------------------ r2g_alias

RE_ANCHOR = re.compile(r"""^(?P<ind>\s*)(?:-\s+)?(?P<key>[\w.\-]+)\s*:\s*&(?P<a>[\w\-]+)\s+"""
                       r"""(?:"(?P<v1>[^"\n\\]+)"|'(?P<v2>[^'\n]+)'|(?P<v3>[^\s"'#&*][^\n#]*?))\s*(?:#.*)?$""", re.M)
RE_ALIAS = re.compile(r"""^\s*(?:-\s+)?(?P<key>[\w.\-]+)\s*:\s*\*(?P<a>[\w\-]+)\s*(?:#.*)?$""", re.M)


@register("r2g_alias")
def r2g_alias(ctx, cands, params):
    for rel, text in ctx.files.items():
        if "&" not in text or "*" not in text or not d08.suffix(rel) in (".yaml", ".yml"):
            continue
        users = {}
        for m in RE_ALIAS.finditer(text):
            users.setdefault(m.group("a"), []).append(m.group("key"))
        for m in RE_ANCHOR.finditer(text):
            keys = users.get(m.group("a"), [])
            if not keys:
                continue
            cls = kclass(*keys)
            if cls == "neutral":
                continue
            g = next(x for x in ("v1", "v2", "v3") if m.group(x) is not None)
            sc = judge(cls, m.group(g))
            if sc >= 0.7:
                _mask_frag(ctx, cands, rel, m.start(g), m.end(g), _kind(cls), sc, "r2g_alias")
    return cands


# ------------------------------------------------------------------ r2g_conn

RE_URL_EMPTY_USER = re.compile(r"""(?i)\b[a-z][a-z0-9+.\-]*://:(?P<pw>[^\s/@:"'`]{3,128})@(?=[\w\[])""")
RE_URL_AT_PW = re.compile(r"""(?i)\b[a-z][a-z0-9+.\-]*://(?P<user>[^\s:/@"'`\\]{1,64}):(?P<pw>[^\s/"'`@\\]*@[^\s/"'`\\]*?)"""
                          r"""@(?P<host>[A-Za-z0-9][\w.\-]*)(?::\d{2,5})?(?=[/?#"'`\s,;)]|$)""", re.M)
RE_SLASH_CRED = re.compile(r"""(?<=[:="'])(?P<user>[A-Za-z_][\w$.\-]{0,40})/(?P<pw>[^\s/@"'`\\]{3,128})@"""
                           r"""(?P<sl>//)?(?P<host>[A-Za-z0-9][\w.\-]*)(?P<port>:\d{2,5}(?![\d.]))?""")
RE_PGPASS = re.compile(r"""(?<![\w.\-:/])(?P<host>(?:[A-Za-z0-9\-]+\.)+[A-Za-z0-9\-]+|localhost|\*):(?P<port>\d{2,5}|\*):"""
                       r"""(?P<db>[\w.\-*]+):(?P<user>[\w.\-*@]+):(?P<pw>[^\s:'"`\\]{3,128})(?=$|[\s'"`])""", re.M)


@register("r2g_conn")
def r2g_conn(ctx, cands, params):
    for rel, text in ctx.files.items():
        if "@" in text:
            for m in RE_URL_EMPTY_USER.finditer(text):
                if judge("strong", m.group("pw")) >= 0.7:
                    _mask_frag(ctx, cands, rel, m.start("pw"), m.end("pw"), "password", 0.85, "r2g_conn")
            for m in RE_URL_AT_PW.finditer(text):
                # userinfo password that itself contains '@': the LAST '@' before the host ends it
                if judge("strong", m.group("pw")) >= 0.7:
                    _mask_frag(ctx, cands, rel, m.start("pw"), m.end("pw"), "password", 0.9, "r2g_conn")
            for m in RE_SLASH_CRED.finditer(text):
                if not (m.group("sl") or m.group("port")):
                    continue
                pw = m.group("pw")
                if judge("strong", pw) >= 0.7 and not d08.VERSION_RE.match(pw):
                    _mask_frag(ctx, cands, rel, m.start("pw"), m.end("pw"), "password", 0.85, "r2g_conn")
        if text.count(":") >= 4:
            for m in RE_PGPASS.finditer(text):
                pw = m.group("pw")
                if pw == "*" or not d08.strong_value_ok(pw):
                    continue
                _mask_frag(ctx, cands, rel, m.start("pw"), m.end("pw"), "password", 0.85, "r2g_conn")
    return cands


# ------------------------------------------------------------------ r2g_placeholder_keep (filter)

@register("r2g_placeholder_keep")
def r2g_placeholder_keep(ctx, cands, params):
    """Keep (never mask) values that are placeholders by construction, whatever proposed them: a token whose body
    after a short vendor prefix is one or two repeated characters (ghp_xxxx..., AKIAXXXX..., sk_test_0000...)."""
    for c in cands:
        if c.decision == "mask" or c.group:
            continue
        if low_diversity(c.value):
            c.decision = "keep"
            c.features["placeholder"] = "low_diversity"
    return cands


# ------------------------------------------------------------------ r2g_cookie

RE_COOKIE_HDR = re.compile(r"""(?i)(?:\bcookie\b|\bset-cookie\b|document\.cookie|--cookie)\s*[:=]?\s*["']?""")
RE_COOKIE_PAIR = re.compile(r"""(?<![\w.\-])(?P<k>[A-Za-z_][\w.\-]{0,60})=(?P<v>[A-Za-z0-9%._~+/=\-]{8,400})(?=$|[;\s"',])""", re.M)
COOKIE_KEY = re.compile(r"(?i)sess|sid$|^sid|auth|token|jwt|remember|login|_identity|secret")


@register("r2g_cookie")
def r2g_cookie(ctx, cands, params):
    """Session cookies: in a Cookie / Set-Cookie header (or document.cookie, curl -b), a k=v pair whose name says
    session / auth / token and whose value is random-looking."""
    for rel, text in ctx.files.items():
        if "ookie" not in text and "OOKIE" not in text and " -b" not in text:
            continue
        for h in RE_COOKIE_HDR.finditer(text):
            le = text.find("\n", h.end())
            le = len(text) if le < 0 else le
            for m in RE_COOKIE_PAIR.finditer(text, h.end(), le):
                k, v = m.group("k"), m.group("v")
                if not COOKIE_KEY.search(k) or d08.HASH_PREFIX_RE.match(v) or d08.UUID_RE.match(v):
                    continue
                if d08.random_looking(v) or d08.machine_value_ok(v) and len(v) >= 20 and not d08.b64_text(v):
                    _mask_frag(ctx, cands, rel, m.start("v"), m.end("v"), "token", 0.85, "r2g_cookie")
    return cands


# ------------------------------------------------------------------ r2g_endpoint_pair

RE_URL_PAIR = re.compile(r"""[\[(,{]\s*(?P<q1>["'])(?:https?|wss?|grpcs?)://[^"'\s]{3,300}(?P=q1)\s*,\s*(?P<q2>["'])"""
                         r"""(?P<v>[A-Za-z0-9_\-.~]{16,200})(?P=q2)\s*[\]),}]""")


@register("r2g_endpoint_pair")
def r2g_endpoint_pair(ctx, cands, params):
    """A (url, credential) pair: a two-element tuple/array/argument list whose first element is a URL and whose
    second is a random-looking token (["https://host/v2", "<key>"], ("wss://...", "<token>"))."""
    for rel, text in ctx.files.items():
        if "://" not in text:
            continue
        for m in RE_URL_PAIR.finditer(text):
            v = m.group("v")
            if d08.HASH_PREFIX_RE.match(v) or d08.UUID_RE.match(v) or d08.VERSION_RE.match(v) or "." in v:
                continue
            if d08.random_looking(v):
                _mask_frag(ctx, cands, rel, m.start("v"), m.end("v"), "secret", 0.8, "r2g_endpoint_pair")
    return cands
