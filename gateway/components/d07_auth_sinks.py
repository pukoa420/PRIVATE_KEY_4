"""D-07 auth sinks: credentials found by WHERE a literal goes, not by what it is called.

Idea (PassFinder / LeakScope): a password is often recognisable only by its position, e.g. the third
argument of a DB driver's connect(host, user, PASSWORD, db), the second argument of login(user, PASSWORD),
the token after an Authorization scheme, the value after a CLI flag. A hand-written table of such sinks
lets us score password-shaped literals in those positions high even without any keyword nearby.

  d07_auth_sinks   generator; sub-detectors toggled by params (all on by default):
     headers   Authorization / Proxy-Authorization / WWW-Authenticate schemes (Basic, Bearer, NTLM,
               Negotiate, Token, Digest) and their token; "Authorization" header set in code with a bare
               literal; X-Auth-Token style header values
     calls     call sinks: login/auth/bind (user, PASSWORD), DB/FTP/SSH connect (host, [port], user,
               PASSWORD, ...), credential constructors, token/password setters and builders,
               curl_easy_setopt(CURLOPT_*PASSWORD|BEARER|USERPWD), auth=(user, PASSWORD) tuples
     tuples    login, password = 'u', 'p'  (multi-assignment: the literal at the position of the
               password-like name)
     cli       --password X / -CertFilePassword X / sshpass -p X / mysql -pX / redis-cli -a X /
               curl -u user:X / netrc "login U password X"
     sql       CREATE ROLE ... PASSWORD 'X' / IDENTIFIED BY 'X'
     pw_keys   *_pw / bind_pw keys (not in the starter keyword list)
  d07_public_examples_keep   keep (never mask) well-known public example tokens (jwt.io sample)

Everything is hand-written.
"""
from __future__ import annotations

import re

from gateway.registry import register

# ---------------------------------------------------------------- value shape

_PLACEHOLDER_WORDS = {
    "password", "passwd", "pass", "pwd", "secret", "changeme", "change_me", "changeit", "example", "foo", "bar",
    "baz", "foobar", "dummy", "sample", "placeholder", "test", "testing", "xxx", "xxxx", "null", "none", "nil",
    "undefined", "true", "false", "admin", "root", "user", "username", "token", "apikey", "api_key", "secret_key",
    "mypassword", "yourpassword", "your_password", "my_password", "redacted", "removed", "hidden", "masked",
    "string", "value", "default", "empty", "blank", "todo", "fixme", "tbd", "n/a", "na", "required", "optional",
    "localhost", "basic", "bearer", "token_here", "insert", "replace", "replaceme", "secretpassword",
    "s3cr3t", "p@ssw0rd", "p4ssw0rd", "passw0rd", "password1", "password123", "123456", "12345678", "qwerty",
    "letmein", "guest", "demo",
}
_PLACEHOLDER_RE = re.compile(
    r"^(?:<.*>|\[.*\]|\$\{.*\}|\$\(.*\)|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|%\(.*|\{\{.*\}\}|\{.*\}|#\{.*\}|x+|X+|\*+|\.+|"
    r"_+|-+|0+|your[_\-\s].*|my[_\-].*|<.*|.*\$\{.*|.*\{\{.*|example.*|.*_?(?:here|placeholder|redacted|removed)|"
    r"process\.env.*|os\.environ.*|env\(.*)$", re.I)
_IDENT_WORDS_RE = re.compile(r"^[a-z]+(?:_[a-z0-9]+){1,}$|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$|^[a-z]+(?:-[a-z]+)+$|"
                             r"^[A-Z]?[a-z]+$|^[a-z]+(?:[A-Z][a-z]+)+$|^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$|^0x[0-9a-fA-F]+$")
# strict mode: snake_case / kebab-case phrases, CONSTANTS, plain or Capitalized words, camelCase and dotted identifiers,
# hex literals: in weak sink positions these are code or prose, not credentials
_PATHISH_RE = re.compile(r"^(?:/|\./|~/|[A-Za-z]:\\)|\.(?:txt|enc|key|pem|p12|pfx|crt|cer|json|ya?ml|conf|cfg|ini|env|sh|log|csv|xml)$|"
                         r"^[a-z]+:$|^(?:file|env|fd|stdin|keychain|vault|op|aws|gcp|azure):", re.I)


def classes(v: str) -> int:
    return (any(c.islower() for c in v) + any(c.isupper() for c in v) + any(c.isdigit() for c in v)
            + any(not c.isalnum() for c in v))


def bad_value(v: str, min_len: int = 3, strict: bool = False) -> bool:
    """True for values that are certainly not a credential (placeholders, env refs, words for 'none')."""
    if len(v) < min_len or len(v) > 4096 or "\n" in v:
        return True
    if any(c.isspace() for c in v):
        return True
    low = v.lower()
    if low in _PLACEHOLDER_WORDS or _PLACEHOLDER_RE.match(v):
        return True
    if strict and (_IDENT_WORDS_RE.match(v) or _PATHISH_RE.search(v)):
        return True
    if "..." in v or "\u2026" in v or "[" in v or "]" in v:
        return True
    if len(set(v)) <= 2:
        return True
    return False


def strong(v: str, min_len: int = 6) -> bool:
    """Password/token-shaped: long enough and at least two character classes, or long random-looking."""
    if bad_value(v, min_len, strict=True):
        return False
    c = classes(v)
    return c >= 2 or len(v) >= 12


_CODEISH_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$|^[A-Z]?[a-z]+$|^[a-z]+(?:[A-Z][a-z]+)+$|"
                         r"^[A-Z][a-z]+(?:[A-Z][a-z]+)+$|^[a-z]+(?:\.[a-z][A-Za-z]*)+$|^0x[0-9a-fA-F]+$")


_SELFDESC_RE = re.compile(r"(?i)pass|secret|token|private|key|example|test|sample|dummy|fake|value|changeme|credential|"
                          r"user|admin|demo|default")


def selfdesc(v: str) -> bool:
    """A letters-only value that names what it stands for ("testpassword", "some-value", "private-key")."""
    return not any(c.isdigit() for c in v) and bool(_SELFDESC_RE.search(v)) and len(v) < 24


def codeish(v: str) -> bool:
    """CONSTANT, word, camelCase / CamelCase identifier, dotted lowercase name, hex literal, path or file name."""
    return bool(_CODEISH_RE.match(v) or _PATHISH_RE.search(v))


def tokenish(v: str, min_len: int = 8) -> bool:
    """Header token shape: >= min_len, digits or mixed case, not a plain word."""
    if bad_value(v, min_len) or codeish(v):
        return False
    has_digit = any(c.isdigit() for c in v)
    mixed = sum(c.isupper() for c in v) >= 2 and sum(c.islower() for c in v) >= 2
    if not (has_digit or mixed):
        return False
    if v.startswith("TlRMTVNTU"):                                # base64 of "NTLMSSP": a protocol message
        return False
    if re.fullmatch(r"[A-Z][a-z]+(?:[A-Z][a-z]+)+", v):        # CamelCase identifier
        return False
    return True


# ---------------------------------------------------------------- argument parsing

_OPEN, _CLOSE = "([{", ")]}"
_LIT_RE = re.compile(r"""\s*(?:new\s+String\s*\(\s*)?[bBrRuUfF]{0,2}(["'`])((?:\\.|(?!\1).)*)\1""", re.S)


def split_args(text: str, i: int, limit: int = 600):
    """text[i] == '('. Returns list of (start, end) spans of top-level args (excluding the parens) or None."""
    depth, q, n = 0, "", len(text)
    end_lim = min(n, i + limit)
    args, s = [], i + 1
    j = i
    while j < end_lim:
        ch = text[j]
        if q:
            if ch == "\\":
                j += 2
                continue
            if ch == q:
                q = ""
            elif ch == "\n" and q != "`":
                return None
        elif ch in "\"'`":
            # a quote char right after a word char is an apostrophe in prose, not a string
            q = ch
        elif ch in _OPEN:
            depth += 1
        elif ch in _CLOSE:
            depth -= 1
            if depth == 0:
                args.append((s, j))
                return args
        elif ch == "," and depth == 1:
            args.append((s, j))
            s = j + 1
        elif ch == ";" and depth == 1:
            return None
        j += 1
    return None


def literal_of(text: str, s: int, e: int):
    """(start, end) of the string literal content if the arg text[s:e] is (or starts with) a literal."""
    m = _LIT_RE.match(text, s, e)
    if not m:
        return None
    rest = text[m.end():e].strip()
    if rest and not re.fullmatch(r"(?:\.\w+\(\s*\))*(?:\s*\)\s*)?", rest):     # "pw".toCharArray() ok
        return None
    return m.start(2), m.end(2)


def first_literal(text: str, s: int, e: int):
    m = re.compile(r"""(["'])((?:\\.|(?!\1)[^\n])*)\1""").search(text, s, e)
    if not m:
        return None
    return m.start(2), m.end(2)


_KW_ARG_RE = re.compile(r"^\s*[A-Za-z_]\w*\s*(?:=(?!=)|:(?!:))")
_HOSTLIKE_RE = re.compile(r"""^\s*["'`]?(?:localhost|[\w-]+(?:\.[\w-]+)+|\d{1,3}(?:\.\d{1,3}){3}|[\w+.-]+://\S*|jdbc:\S*)(?::\d+)?["'`]?\s*$""", re.I)
_NUM_RE = re.compile(r"^\s*\d+\s*$")
_HOSTVAR_RE = re.compile(r"(?i)host|server|addr|url|uri|dsn|endpoint|ip\b|domain")
_USERVAR_RE = re.compile(r"(?i)user|login|account|name|uid|principal|\bdn\b|bind_?dn|email")
_PASSVAR_RE = re.compile(r"(?i)pass|pwd|secret|token|key|cred")

# callee name tables (matched against the last identifier before '(')
_LOGIN_RE = re.compile(r"(?i)^(?:\w*_)?(?:log_?in|log_?on|sign_?in|authenticate|auth|basic_?auth|digest_?auth|"
                       r"set_?basic_?auth|with_?basic_?auth|use_?basic_?auth|simple_?bind(?:_s)?|bind_s|ldap_?bind|"
                       r"sasl_?bind(?:_s)?|starttls_?login|http_?basic_?auth|proxy_?auth|set_?credentials|"
                       r"with_?credentials|set_?proxy_?credentials)$")
_PAIR_CTOR_RE = re.compile(r"^(?:HTTPBasicAuth|HTTPDigestAuth|HTTPProxyAuth|BasicAuth|DigestAuth|BasicAuthentication|"
                           r"UsernamePasswordCredentials|UsernamePasswordAuthenticationToken|PasswordAuthentication|"
                           r"NetworkCredential|BasicCredentials|PasswordCredential|SimpleCredentials|"
                           r"BasicAuthCredentials|BasicAuthenticator|Authenticator|AuthInfo|PlainCredentials|"
                           r"UserPassCredentials|UsernamePassword\w*|\w*BasicAuth\w*)$")
_CRED_CTOR_RE = re.compile(r"^(?:\w*Credentials?(?:Value|Provider|Info)?|\w*Secret(?:Value)?|\w*ApiKey(?:Credential)?"
                           r"|\w*AuthToken|\w*AccessToken|\w*BearerToken)$")
_SETTER_RE = re.compile(r"(?i)^(?:set|with|use|put|add)_?(?:auth_?token|token|access_?token|api_?key|apikey|password|"
                        r"passwd|secret|client_?secret|cipher_?key|secret_?key|private_?key|bearer_?token|bearer|"
                        r"bearer_?auth|credentials?|auth_?key|app_?secret|consumer_?secret|refresh_?token|"
                        r"session_?token|signing_?key|encryption_?key|master_?key|access_?key|auth_?password|"
                        r"key_?password|keystore_?password|trust_?store_?password|proxy_?password|"
                        r"o_?auth_?token|oauth_?token)$")
_BUILDER_RE = re.compile(r"^(?:password|passwd|token|apiKey|api_key|secret|clientSecret|client_secret|accessToken|"
                         r"access_token|authToken|auth_token|bearerToken|bearer_token|secretKey|secret_key|"
                         r"appSecret|consumerSecret|signingKey|encryptionKey|masterKey|privateKey)$")
_CONNECT_RE = re.compile(r"(?i)^(?:\w*connect\w*|\w*_conn|open_?conn\w*|get_?connection|mysqli|pdo|ftp|ftp_tls|"
                         r"connection|open_?session|new_?session|create_?client|\w*_login_client|sftp_?client|"
                         r"ssh_?client|db_?open|open_?db)$")
_CALL_RE = re.compile(r"(?<![\w$])(?:new\s+)?([A-Za-z_][\w$]*)\s*\(")
_CURL_RE = re.compile(r"curl_easy_setopt\s*\([^,\n]+,\s*CURLOPT_(XOAUTH2_BEARER|PASSWORD|USERPWD|KEYPASSWD|"
                      r"PROXYPASSWORD|PROXYUSERPWD|TLSAUTH_PASSWORD|SSLKEYPASSWD|PROXY_TLSAUTH_PASSWORD)\s*,\s*"
                      r"(?:L)?\"([^\"\n]+)\"")
_AUTH_TUPLE_RE = re.compile(r"""(?i)\b(?:http_|basic_|proxy_|ssl_)?auth\s*(?:=|:|=>)\s*[(\[]\s*([bru]?(["'])(?:\\.|(?!\2).)*\2)"""
                            r"""\s*,\s*[bru]?(["'])((?:\\.|(?!\3)[^\n])*)\3\s*[)\]]""")

_SKIP_NAMES = {"if", "for", "while", "switch", "return", "print", "printf", "println", "format", "log", "debug",
               "info", "warn", "error", "assert", "assertEquals", "expect", "equal", "get", "post", "put", "patch",
               "delete", "fetch", "require", "import", "include", "describe", "it", "test", "t", "_", "gettext",
               "translate", "i18n", "tr", "len", "str", "int", "dict", "list", "set", "tuple", "isinstance"}


def _lit(text, a):
    return literal_of(text, a[0], a[1])


def _call_sinks(ctx, rel, text, out, p):
    s_hi, s_mid = p["score_high"], p["score_mid"]
    for m in _CALL_RE.finditer(text):
        name = m.group(1)
        if name in _SKIP_NAMES or len(name) < 3 and name.lower() not in ("db",):
            continue
        kind = None
        if _PAIR_CTOR_RE.match(name):
            kind = "pair"
        elif _LOGIN_RE.match(name):
            kind = "login"
        elif _SETTER_RE.match(name):
            kind = "setter"
        elif _BUILDER_RE.match(name):
            kind = "builder"
        elif _CRED_CTOR_RE.match(name):
            kind = "cred"
        elif _CONNECT_RE.match(name):
            kind = "connect"
        if kind is None:
            continue
        args = split_args(text, m.end() - 1)
        if not args or (len(args) == 1 and args[0][0] == args[0][1]):
            continue
        pos = [a for a in args if not _KW_ARG_RE.match(text[a[0]:a[1]])]
        if kind in ("pair", "login"):
            # (user, PASSWORD [, ...]): the literal right after the user argument
            if len(pos) >= 2:
                lit = _lit(text, pos[1])
                if lit:
                    v = text[lit[0]:lit[1]]
                    if not bad_value(v) and not selfdesc(v) and (classes(v) >= 2 or len(v) >= 12):
                        out.append((lit, s_hi, "password", f"{kind}:{name}"))
        elif kind in ("setter", "builder"):
            if kind == "builder" and len(args) != 1:
                continue
            for a in pos[:2]:
                direct = _lit(text, a)
                lit = direct or (first_literal(text, a[0], a[1]) if kind == "setter" else None)
                if lit:
                    v = text[lit[0]:lit[1]]
                    if bad_value(v, 4) or _PATHISH_RE.search(v) or selfdesc(v):
                        continue
                    if kind == "setter" and direct:
                        ok = re.fullmatch(r"[a-z]{4,}", v) is not None or not codeish(v)
                    else:
                        ok = strong(v, 8)
                    if ok:
                        out.append((lit, s_hi, "token", f"{kind}:{name}"))
        elif kind == "cred":
            for a in pos[:3]:
                lit = _lit(text, a)
                if lit:
                    v = text[lit[0]:lit[1]]
                    if strong(v, 8) and not selfdesc(v):
                        sc = s_mid if re.search(r"(?:Token|ApiKey|Secret)$", name) else p["score_cred"]
                        out.append((lit, sc, "password", f"cred:{name}"))
        elif kind == "connect":
            # (host, [port], user, PASSWORD, [db]) / (host, SECRET) / (url, user, PASSWORD)
            if len(pos) < 2:
                continue
            i0 = 0
            first = text[pos[0][0]:pos[0][1]]
            host_like = bool(_HOSTLIKE_RE.match(first) or _HOSTVAR_RE.search(first))
            if not host_like:
                continue
            i = 1
            while i < len(pos) and _NUM_RE.match(text[pos[i][0]:pos[i][1]]):
                i += 1                                  # port
            if i >= len(pos):
                continue
            a_user = text[pos[i][0]:pos[i][1]]
            lit_user = _lit(text, pos[i])
            user_like = bool(lit_user) or bool(_USERVAR_RE.search(a_user))
            if user_like and i + 1 < len(pos) and not _PASSVAR_RE.search(a_user):
                lit = _lit(text, pos[i + 1])
                if lit and not bad_value(text[lit[0]:lit[1]]) and not selfdesc(text[lit[0]:lit[1]]):
                    out.append((lit, s_hi, "password", f"connect:{name}"))
            elif lit_user and len(pos) == i + 1 + i0:
                v = text[lit_user[0]:lit_user[1]]
                if strong(v, 8) and not _HOSTLIKE_RE.match(v):
                    out.append((lit_user, s_mid, "password", f"connect2:{name}"))
    for m in _CURL_RE.finditer(text):
        v, st = m.group(2), m.start(2)
        if m.group(1).endswith("USERPWD") and ":" in v:
            k = v.index(":") + 1
            v, st = v[k:], st + k
        if not bad_value(v):
            out.append(((st, st + len(v)), s_hi, "password", "curl_setopt"))
    for m in _AUTH_TUPLE_RE.finditer(text):
        v = m.group(4)
        if not bad_value(v):
            out.append(((m.start(4), m.end(4)), s_hi, "password", "auth_tuple"))


# ---------------------------------------------------------------- headers

_SCHEME_RE = re.compile(r"(?i)(?<![\w-])(basic|bearer|ntlm|negotiate|token|digest|apikey|api-key|sso-key)[ \t]+"
                        r"([A-Za-z0-9+/=._~\-]{8,})(?![A-Za-z0-9+/=._~\-])")
_SCHEME_RE = re.compile(_SCHEME_RE.pattern.replace("._~", "._~_"))
_AUTH_LINE_RE = re.compile(r"(?i)auth|header|bearer|credential")
_AUTH_HDR_LIT_RE = re.compile(r"""(?i)["'](?:proxy-)?authorization["']\s*(?:,|:|=>|\]\s*=)\s*["']([^"'\s]{8,})["']""")
_X_HDR_RE = re.compile(r"""(?<![\w-])((?i:x-[\w-]*(?:token|key|secret|auth|signature)|(?:private|access|auth|api|session)-(?:token|key))"""
                       r"""|(?:[A-Z][A-Za-z0-9]*-)+(?:Token|Key|Secret|Auth|Signature))"""
                       r"""\\?["']?[ \t]*(?::|,|=>)[ \t]*\\?["']?[ \t]*([A-Za-z0-9+/=._~\-]{12,})(?![A-Za-z0-9+/=._~\-])""")


_AUTH_BARE_RE = re.compile(r"(?i)(?<![\w-])(?:proxy-)?authorization[ \t]*:[ \t]*(?!(?:basic|bearer|ntlm|negotiate|digest|"
                           r"token|aws4|hmac|oauth|sso-key|apikey)\b)([A-Za-z0-9+/=._~\-]{8,})(?![A-Za-z0-9+/=._~\-])")
_OAUTH_PARAM_RE = re.compile(r"""(?i)\boauth_(?:token|signature|nonce|consumer_key|verifier|token_secret)=\\?["']([^"'\\\s,]{6,})\\?["']""")
_B64_PAIR_RE = re.compile(r"""(?i)\b(?:b64encode|standard_b64encode|urlsafe_b64encode|btoa|encodeToString|strict_encode64|"""
                          r"""encode64|base64_encode|EncodeToString|toBase64)\s*\(\s*(?:new\s+String\s*\(\s*)?[bBuU]?(["'`])"""
                          r"""([^"'`\s:]{1,64}:[^"'`\s]{3,128})\1""")
_CMP_RE = re.compile(r"""(?i)pass(?:word|wd)?["']?\]?\)?[ \t]*(?:===?|!==?|\.equals\(|==)[ \t]*["']([^"'\s]{4,})["']""")


def _header_sinks(ctx, rel, text, out, p):
    s = p["score_header"]
    if "uthorization" in text or "UTHORIZATION" in text:
        for m in _AUTH_BARE_RE.finditer(text):
            v = m.group(1)
            if tokenish(v, 8):
                out.append(((m.start(1), m.end(1)), s, "token", "auth_bare"))
    if "oauth_" in text:
        for m in _OAUTH_PARAM_RE.finditer(text):
            v = m.group(1)
            if not bad_value(v, 6) and not codeish(v) and not selfdesc(v):
                out.append(((m.start(1), m.end(1)), s, "token", "oauth_param"))
    for m in _B64_PAIR_RE.finditer(text):
        v = m.group(2)
        pw = v.split(":", 1)[1]
        if not bad_value(pw) and not selfdesc(pw) and not pw.startswith(("$", "{", "%")) and "//" not in v:
            out.append(((m.start(2), m.end(2)), s, "password", "b64_pair"))
    for m in _CMP_RE.finditer(text):
        v = m.group(1)
        if not bad_value(v) and not selfdesc(v) and not codeish(v):
            out.append(((m.start(1), m.end(1)), p["score_mid"], "password", "compare"))
    low = text.lower()
    if any(k in low for k in ("basic", "bearer", "ntlm", "negotiate", "token", "digest", "apikey", "api-key", "sso-key")):
        for m in _SCHEME_RE.finditer(text):
            scheme, v = m.group(1).lower(), m.group(2)
            ls, le = ctx.line_bounds(rel, m.start())
            line = text[ls:le]
            prev = text[m.start() - 1] if m.start() > 0 else " "
            ctx_ok = bool(_AUTH_LINE_RE.search(line)) or prev in "\"'`"
            if scheme in ("token", "digest", "apikey", "api-key", "sso-key") and not re.search(r"(?i)authoriz", line):
                continue
            if not ctx_ok:
                continue
            if scheme in ("basic", "ntlm", "negotiate"):
                k = 0
                while k < len(v) and (v[k].isalnum() or v[k] in "+/="):
                    k += 1
                v = v[:k]
            if scheme == "digest":
                continue            # Digest username="..", response=".." : key=value pairs, left to keyword rules
            v = v.rstrip(".")
            if not tokenish(v, 8):
                continue
            out.append(((m.start(2), m.start(2) + len(v)), s, "token", f"scheme:{scheme}"))
    if "uthorization" in text:
        for m in _AUTH_HDR_LIT_RE.finditer(text):
            v = m.group(1)
            if re.match(r"(?i)(basic|bearer|ntlm|negotiate|token|digest)\b", v):
                continue
            if tokenish(v, 12):
                out.append(((m.start(1), m.end(1)), s, "token", "auth_header_literal"))
    for m in _X_HDR_RE.finditer(text):
        v = m.group(2)
        if tokenish(v, 12) and any(c.isdigit() for c in v):
            out.append(((m.start(2), m.end(2)), p["score_mid"], "token", "x_header"))


# ---------------------------------------------------------------- tuples

_TUPLE_RE = re.compile(r"""(?m)^[ \t]*\(?\s*((?:[A-Za-z_][\w.]*\s*,\s*)+[A-Za-z_][\w.]*)\s*\)?\s*=\s*\(?\s*"""
                       r"""((?:[bru]?(["'])(?:\\.|(?!\3)[^\n])*\3\s*,\s*)+[bru]?["'](?:\\.|[^"'\n])*["'])\s*\)?\s*;?\s*$""")
_TLIT_RE = re.compile(r"""[bru]?(["'])((?:\\.|(?!\1)[^\n])*)\1""")
_PWNAME_RE = re.compile(r"(?i)(?:pass|pwd|secret|token|api_?key|apikey|credential|auth)")


def _tuple_sinks(ctx, rel, text, out, p):
    if "," not in text:
        return
    for m in _TUPLE_RE.finditer(text):
        names = [n.strip() for n in m.group(1).split(",")]
        lits = list(_TLIT_RE.finditer(text, m.start(2), m.end(2)))
        if len(names) != len(lits):
            continue
        for n, lm in zip(names, lits):
            if _PWNAME_RE.search(n.split(".")[-1]):
                v = lm.group(2)
                if not bad_value(v) and not selfdesc(v):
                    out.append(((lm.start(2), lm.end(2)), p["score_high"], "password", "tuple_assign"))


# ---------------------------------------------------------------- cli / sql / *_pw keys

_VAL = r"""(?:"([^"\s]{3,})"|'([^'\s]{3,})'|([^\s"'`;|&<>()]{3,}))"""
_CLI_FLAG_RE = re.compile(r"(?i)(?<![\w-])--?[\w-]*(?:password|passwd|passphrase|pass|pwd|token|secret|api-?key|apikey)"
                          r"[\w-]*[ \t]+" + _VAL)
_CLI_SHORT_RE = re.compile(r"(?<![\w-])(?:sshpass[ \t]+-p|redis-cli\b[^\n]*?[ \t]-a|(?:mysql|mysqldump|mysqladmin|mariadb)"
                           r"\b[^\n]*?[ \t]-p)[ \t]*" + _VAL)
_CLI_USER_RE = re.compile(r"(?<![\w-])(?:-u|--user|--proxy-user|-U)[ \t]+[\"']?[^\s:\"'@$]+:([^\s\"'@]{3,})")
_CLI_USER_LINE_RE = re.compile(r"(?i)\b(?:curl|wget|http|httpie|xh)\b|--user\b|--proxy-user\b")
_NETRC_RE = re.compile(r"\bmachine[ \t]+\S+[ \t]+login[ \t]+\S+[ \t]+password[ \t]+(\S+)")
_SQL_RE = re.compile(r"(?i)\b(?:password|identified[ \t]+by)[ \t]*=?[ \t]*'+([^'\s]{3,})'")
_SQL_FN_RE = re.compile(r"(?i)\b(?:old_)?password[ \t]*\([ \t]*'([^'\s]{3,})'[ \t]*\)")
_SQL_LINE_RE = re.compile(r"(?i)\b(?:create|alter)[ \t]+(?:user|role|login)\b|\bgrant\b|identified[ \t]+by|"
                          r"\bwith[ \t]+(?:\w+[ \t]+)*password\b|\blogin[ \t]+password\b")
_PW_KEY_RE = re.compile(r"""(?i)(?<![\w-])[\w.-]{0,120}(?:[_.-]pw|bindpw|[_.-]pass)["']?[ \t]*(?::=|=>|[:=])[ \t]*(["']?)"""
                        r"""([^\s"',;`)\]}]{3,})""")
_CODE_EXT = (".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala", ".swift",
             ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".pl", ".lua", ".dart", ".groovy", ".patch", ".diff")


def _cli_sinks(ctx, rel, text, out, p):
    s = p["score_high"]
    low = text.lower()
    if "-" in text and any(k in low for k in ("pass", "pwd", "token", "secret", "key")):
        for m in _CLI_FLAG_RE.finditer(text):
            g = 1 if m.group(1) else (2 if m.group(2) else 3)
            v = m.group(g)
            flag = m.group(0)[:m.start(g) - m.start()].strip().lower()
            kw = re.search(r"(?:password|passwd|passphrase|pass|pwd|token|secret|api-?key|apikey)([\w-]*)$", flag)
            if kw and re.search(r"file|list|path|dir|len|policy|prompt|stdin|env|reset|type|name|id|count|max|min|"
                                r"hash|algo|endpoint|url|uri|ttl|expir|header|field|param|var|store$", kw.group(1)):
                continue
            pm = re.match(r"[a-z_]{2,12}:(?!//)", v)
            if pm:                                                  # openssl -pass pass:XYZ
                if re.match(r"(?:file|env|fd|stdin):", v):
                    continue
                g_start = m.start(g) + pm.end()
                v = v[pm.end():]
                if bad_value(v):
                    continue
                out.append(((g_start, g_start + len(v)), s, "password", "cli_flag"))
                continue
            if v.startswith(("-", "$", "%", "<", "{", "[")) or bad_value(v) or _PATHISH_RE.search(v):
                continue
            if selfdesc(v) or (g == 3 and re.fullmatch(r"[A-Z]?[a-z]+|[A-Z][A-Z0-9_]*|[A-Z][a-z]+(?:[A-Z][a-z]+)+", v)):
                continue        # bare word after the flag: prose ("--password option"), CONSTANT, Word
            out.append(((m.start(g), m.end(g)), s, "password", "cli_flag"))
    for rx, tag in ((_CLI_SHORT_RE, "cli_short"),):
        for m in rx.finditer(text):
            g = 1 if m.group(1) else (2 if m.group(2) else 3)
            v = m.group(g)
            if v.startswith(("-", "$", "%", "<", "{")) or bad_value(v):
                continue
            if selfdesc(v) or (g == 3 and not (strong(v, 6) and classes(v) >= 3)):
                continue        # unquoted -pXXX: only clearly password-shaped values
            out.append(((m.start(g), m.end(g)), s, "password", tag))
    for m in _CLI_USER_RE.finditer(text):
        v = m.group(1)
        if v.startswith(("$", "%", "<", "{")) or bad_value(v) or v.isdigit() or selfdesc(v) or _PATHISH_RE.search(v):
            continue
        if not _CLI_USER_LINE_RE.search(ctx.line_text(rel, m.start())):
            continue
        out.append(((m.start(1), m.end(1)), s, "password", "cli_user"))
    if "machine" in text:
        for m in _NETRC_RE.finditer(text):
            if not bad_value(m.group(1)):
                out.append(((m.start(1), m.end(1)), s, "password", "netrc"))


def _sql_sinks(ctx, rel, text, out, p):
    if "'" not in text:
        return
    for m in _SQL_RE.finditer(text):
        line = ctx.line_text(rel, m.start())
        if not _SQL_LINE_RE.search(line):
            continue
        v = m.group(1)
        if not bad_value(v):
            out.append(((m.start(1), m.end(1)), p["score_high"], "password", "sql"))
    for m in _SQL_FN_RE.finditer(text):
        v = m.group(1)
        if not bad_value(v) and not selfdesc(v):
            out.append(((m.start(1), m.end(1)), p["score_high"], "password", "sql"))


_QUERY_RE = re.compile(r"(?i)(?:[?&;]|%26|%3F)(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|auth|secret|"
                       r"client[_-]?secret|secret[_-]?key|password|passwd|pwd|sig|signature|key|app[_-]?secret|"
                       r"private[_-]?token|session[_-]?token|sessionid|sid|oauth_(?:token(?:_secret)?|verifier|"
                       r"consumer_key|signature|nonce))(?:=|%3D)([^&%\s\"'#<>`)\]}]{6,})")


def _query_sinks(ctx, rel, text, out, p):
    """Credential-taking URL query parameters (?apiKey=..&secret_key=..), also inside code string literals."""
    if "=" not in text:
        return
    for m in _QUERY_RE.finditer(text):
        v = m.group(1).rstrip(".,;:\\")
        if v.startswith(("$", "%7B", "{", "<", "%s", "%(")) or "{" in v or "${" in v:
            continue
        if not tokenish(v, 8) and not (strong(v, 6) and not selfdesc(v) and not codeish(v)):
            continue
        out.append(((m.start(1), m.start(1) + len(v)), p["score_mid"], "token", "query"))


def _pw_key_sinks(ctx, rel, text, out, p):
    in_code = rel.lower().endswith(_CODE_EXT)
    for m in _PW_KEY_RE.finditer(text):
        v = m.group(2)
        if in_code and not m.group(1):
            continue
        if v.startswith(("$", "%", "<", "{")) or bad_value(v) or "(" in v or v.endswith("\\") or ":" in v:
            continue
        if re.fullmatch(r"[a-z]+(?:_[a-z0-9]+)+|0x[0-9a-fA-F]+", v):
            continue
        out.append(((m.start(2), m.end(2)), p["score_mid"], "password", "pw_key"))


_PARTS = {"headers": _header_sinks, "calls": _call_sinks, "tuples": _tuple_sinks, "cli": _cli_sinks,
          "sql": _sql_sinks, "pw_keys": _pw_key_sinks, "query": _query_sinks}


@register("d07_auth_sinks")
def d07_auth_sinks(ctx, cands, params):
    """params: parts (list, default all), score_high (0.85), score_mid (0.7), score_header (0.85),
    skip_ext (list of suffixes not scanned, default none)."""
    p = {"score_high": float(params.get("score_high", 0.85)), "score_mid": float(params.get("score_mid", 0.7)),
         "score_header": float(params.get("score_header", 0.85)), "score_cred": float(params.get("score_cred", 0.4))}
    parts = params.get("parts") or list(_PARTS)
    skip_ext = tuple(params.get("skip_ext", ()))
    for rel, text in ctx.files.items():
        if skip_ext and rel.lower().endswith(skip_ext):
            continue
        out: list = []
        for name in parts:
            fn = _PARTS.get(name)
            if fn is None:
                continue
            fn(ctx, rel, text, out, p)
        seen = set()
        for (s, e), score, kind, why in out:
            if (s, e) in seen or e <= s:
                continue
            seen.add((s, e))
            c = ctx.candidate(rel, s, e, kind=kind, score=score, source="d07_auth_sinks", features={"sink": why})
            cands.append(c)
    return cands


# well-known public example values (documentation tokens), never a real secret
_PUBLIC_EXAMPLES = (
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",   # jwt.io sample payload
)


@register("d07_public_examples_keep")
def d07_public_examples_keep(ctx, cands, params):
    """Mark candidates containing a well-known public documentation value as keep."""
    for c in cands:
        if any(x in c.value for x in _PUBLIC_EXAMPLES):
            c.decision = "keep"
    return cands
