"""D-06 string folding: constant string expressions are folded, the folded value is re-scanned.

Secrets are often split into pieces that no single-literal rule sees:

    _DB_PW_A = "Mariu"; _DB_PW_B = "s2041!"; DB_PASSWORD = _DB_PW_A + _DB_PW_B
    String password = "qkrvhtns-wpd" + "jmcxf";
    KEY = "".join(["ab12", "cd34", "ef56"])      const k = ["ab12", "cd34"].join("");
    KEY = "tset_ks"[::-1]      "".join(reversed("..."))      "...".split("").reverse().join("")
    TOKEN = ("part one"\n "part two")           private static final String K = "p1"\n + "p2";
    "Bearer {}".format("..."), "%s%s" % ("a", "b"), fmt.Sprintf("%s%s", "a", "b")

A small per-language tokenizer (strings, comments, identifiers, operators) feeds a tiny constant folder:
literals, identifiers bound exactly once in the file to a literal, `+`, implicit concatenation, joins,
reversal, format/%-format with constant arguments. The folded value is put back into a synthetic line
(`<statement prefix> "<folded>"`) and re-scanned with the baseline rules (known token formats,
keyword assignment, URL credentials). If it is a secret, EVERY fragment literal is proposed with one
shared group (all-or-nothing): the scorer counts any >=60% window of the value and any short fragment
as a leak. Identifiers and operators are never masked, only literal contents.

params:
  score (0.85)        score of fragments whose folded value the baseline rules flag
  shape (false)       also flag "obfuscated" folds (reversal, joins, pure literal splits) whose value is
                      credential-shaped, even without a keyword (bland names like `blob`, `seed`)
  shape_score (0.7)   score of those
  min_len (6)         minimum folded length
  max_file_chars (2_000_000)
"""
from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter

from gateway.components.starter_regex import KEYWORD_RE, KNOWN_RE, URL_CRED_RE, _value_ok
from gateway.registry import register

PY_EXT = {".py", ".pyw", ".pyi"}
CLIKE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".kts", ".go", ".cs", ".c", ".cc",
             ".cpp", ".h", ".hpp", ".scala", ".swift", ".rs", ".dart", ".groovy", ".gradle", ".php"}
RB_EXT = {".rb"}
JS_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
TRIPLE_EXT = PY_EXT | {".kt", ".kts", ".scala", ".swift", ".groovy", ".dart", ".java"}

OPS = ["===", "!==", "**=", "//=", "...", "==", "!=", "<=", ">=", "=>", ":=", "+=", "-=", "*=", "/=", "%=", "::",
       "->", "**", "//", "&&", "||", "??", "..", "<<", ">>"]
PY_PREFIX = {"r", "b", "u", "f", "rb", "br", "fr", "rf", "R", "B", "U", "F", "Rb", "bR", "RB", "BR", "rB", "Br",
             "fR", "Rf", "FR", "RF", "rF", "Fr"}
REVERSE_FUNCS = {"reverse", "reversed", "strrev", "reverseString", "rev", "reverse_string"}
FORMAT_FUNCS = {"format", "Sprintf", "sprintf", "Format"}
START_PREV = {"=", ":=", ":", "(", ",", "[", "{", "=>", "?", "||", "??", "&&", "return", "yield", "L", None,
              "+=", "<<"}
_ID_START = re.compile(r"[A-Za-z_$]")
_ID = re.compile(r"[A-Za-z_$][\w$]*")
_NUM = re.compile(r"\d[\w.]*")
_CALL_TAIL = re.compile(r"[\w.$\[\]<>:]*\(\s*$")
_PH = re.compile(r"\{\d*\}|%[sdv]|%\(\w+\)s|\{\w+\}")


class Tok:
    __slots__ = ("k", "s", "e", "cs", "ce", "const", "text")

    def __init__(self, k, s, e, text="", cs=0, ce=0, const=True):
        self.k, self.s, self.e, self.text, self.cs, self.ce, self.const = k, s, e, text, cs, ce, const


def _suffix(rel):
    name = rel.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def tokenize(text: str, ext: str):
    """Tokens: S (string; cs/ce content span; const False for f-strings / templates with expressions),
    I (identifier), N (number), O (operator), L (newline). Comments are skipped."""
    py = ext in PY_EXT
    hash_comment = py or ext in RB_EXT or ext == ".php"
    slash_comment = not py and ext not in RB_EXT
    backtick = ext in JS_EXT or ext == ".go"
    triple = ext in TRIPLE_EXT
    toks = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\n":
            toks.append(Tok("L", i, i + 1))
            i += 1
            continue
        if ch in " \t\r\f\v":
            i += 1
            continue
        if hash_comment and ch == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if slash_comment and ch == "/" and i + 1 < n and text[i + 1] in "/*":
            if text[i + 1] == "/":
                j = text.find("\n", i)
                i = n if j < 0 else j
            else:
                j = text.find("*/", i + 2)
                i = n if j < 0 else j + 2
            continue
        if ch in "\"'" or (backtick and ch == "`"):
            prefix = ""
            if py and toks and toks[-1].k == "I" and toks[-1].e == i and toks[-1].text in PY_PREFIX:
                prefix = toks.pop().text.lower()
            start = i
            q = ch
            if triple and text.startswith(q * 3, i):
                j = text.find(q * 3, i + 3)
                while j > 0 and "r" not in prefix and _escaped(text, j):
                    j = text.find(q * 3, j + 1)
                end = n if j < 0 else j + 3
                toks.append(Tok("S", start, end, q * 3, i + 3, max(i + 3, end - 3), const=False))
                i = end
                continue
            j = i + 1
            raw = "r" in prefix or (ch == "`" and ext == ".go")
            multiline = ch == "`"
            ok = False
            while j < n:
                c = text[j]
                if c == "\\" and not raw:
                    j += 2
                    continue
                if c == q:
                    ok = True
                    break
                if c == "\n" and not multiline:
                    break
                j += 1
            if not ok:
                i = j  # unterminated: drop the rest of the line
                continue
            content = text[i + 1:j]
            const = True
            if "f" in prefix and re.search(r"(?<!\{)\{(?!\{)", content):
                const = False
            if ch == "`" and "${" in content:
                const = False
            if ext == ".php" and ch == '"' and "$" in content:
                const = False
            if ext in RB_EXT and ch == '"' and "#{" in content:
                const = False
            toks.append(Tok("S", i, j + 1, q, i + 1, j, const=const))
            i = j + 1
            continue
        if _ID_START.match(ch):
            m = _ID.match(text, i)
            toks.append(Tok("I", i, m.end(), m.group(0)))
            i = m.end()
            continue
        if ch.isdigit():
            m = _NUM.match(text, i)
            toks.append(Tok("N", i, m.end(), m.group(0)))
            i = m.end()
            continue
        for op in OPS:
            if text.startswith(op, i):
                break
        else:
            op = ch
        toks.append(Tok("O", i, i + len(op), op))
        i += len(op)
    return toks


def _escaped(text, j):
    k = j
    while k > 0 and text[k - 1] == "\\":
        k -= 1
    return (j - k) % 2 == 1


class Fold:
    __slots__ = ("value", "frags", "strong", "parts", "idents")

    def __init__(self, value, frags, strong=False, parts=1, idents=0):
        self.value, self.frags, self.strong, self.parts, self.idents = value, frags, strong, parts, idents


class Folder:
    def __init__(self, text, toks, ext, bindings):
        self.text, self.toks, self.ext, self.bind = text, toks, ext, bindings
        self.py = ext in PY_EXT
        self.depth = 0

    # -- token navigation (newlines are skipped inside brackets and around `+`)
    def nxt(self, i, depth):
        toks = self.toks
        n = len(toks)
        while i < n and toks[i].k == "L":
            if depth > 0:
                i += 1
                continue
            # newline at depth 0: continue only if the statement goes on with `+` (Java style) or a `\`
            j = i
            while j < n and toks[j].k == "L":
                j += 1
            if j < n and toks[j].k == "O" and toks[j].text == "+":
                i = j
                continue
            return i
        return i

    def tok(self, i):
        return self.toks[i] if 0 <= i < len(self.toks) else None

    def is_op(self, i, *ops):
        t = self.tok(i)
        return t is not None and t.k == "O" and t.text in ops

    def content(self, t):
        return self.text[t.cs:t.ce]

    # -- grammar
    def sum_expr(self, i, depth):
        """operand (('+' | adjacent string) operand)* -> (j, Fold) or None"""
        r = self.postfix(i, depth)
        if r is None:
            return None
        j, f = r
        vals, frags = [f.value], list(f.frags)
        strong, parts, idents = f.strong, f.parts, f.idents
        while True:
            k = self.nxt(j, depth)
            t = self.tok(k)
            if t is None:
                break
            if t.k == "O" and t.text == "+":
                k2 = self.nxt(k + 1, max(depth, 1))   # a newline after `+` continues the expression
                r = self.postfix(k2, depth)
                if r is None:
                    return None
            elif t.k == "S" and self.tok(j - 1) is not None and self.tok(j - 1).k == "S" and \
                    (self.py or self.ext in (".c", ".cc", ".cpp", ".h")):
                r = self.postfix(k, depth)       # implicit concatenation of adjacent literals
                if r is None:
                    break
            else:
                break
            j, g = r
            vals.append(g.value)
            frags += g.frags
            strong = strong or g.strong
            parts += g.parts
            idents += g.idents
        return j, Fold("".join(vals), frags, strong, parts, idents)

    def postfix(self, i, depth):
        r = self.primary(i, depth)
        if r is None:
            return None
        j, f = r
        while True:
            k = self.nxt(j, depth)
            t = self.tok(k)
            if t is None:
                return j, f
            # [::-1]
            if t.k == "O" and t.text == "[" and self.is_op(k + 1, "::") and self.is_op(k + 2, "-") and \
                    self.tok(k + 3) is not None and self.tok(k + 3).text == "1" and self.is_op(k + 4, "]"):
                f = Fold(f.value[::-1], f.frags, True, f.parts, f.idents)
                j = k + 5
                continue
            if t.k == "O" and t.text == "." and self.tok(k + 1) is not None and self.tok(k + 1).k == "I":
                name = self.tok(k + 1).text
                # "...".split("").reverse().join("")
                if name == "split" and self._call_str_arg(k + 2) == "" and self.is_op(k + 5, ".") and \
                        self.tok(k + 6) is not None and self.tok(k + 6).text == "reverse" and \
                        self.is_op(k + 7, "(") and self.is_op(k + 8, ")") and self.is_op(k + 9, ".") and \
                        self.tok(k + 10) is not None and self.tok(k + 10).text == "join" and \
                        self._call_str_arg(k + 11) == "":
                    f = Fold(f.value[::-1], f.frags, True, f.parts, f.idents)
                    j = k + 14
                    continue
                # SEP.join(iterable)   (Python) ; f must be a bare literal separator
                if name == "join" and self.is_op(k + 2, "(") and f.parts == 1 and len(f.frags) <= 1:
                    sep = f.value
                    r = self.iterable(k + 3, depth + 1)
                    if r is None:
                        return None
                    jj, items = r
                    if not self.is_op(jj, ")"):
                        return None
                    frags = [x for g in items for x in g.frags]
                    f = Fold(sep.join(g.value for g in items), frags, True,
                             sum(g.parts for g in items), sum(g.idents for g in items))
                    j = jj + 1
                    continue
                # TEMPLATE.format(args)
                if name == "format" and self.is_op(k + 2, "("):
                    r = self.args(k + 3, depth + 1)
                    if r is None:
                        return None
                    jj, items = r
                    v = _apply_format(f.value, [g.value for g in items])
                    if v is None:
                        return None
                    f = Fold(v, [x for g in items for x in g.frags], True, sum(g.parts for g in items) + 1,
                             sum(g.idents for g in items))
                    j = jj
                    continue
                return None      # some other method call: not a constant
            # TEMPLATE % (args) / TEMPLATE % "x"
            if t.k == "O" and t.text == "%" and self.py:
                k2 = self.nxt(k + 1, depth)
                if self.is_op(k2, "("):
                    r = self.args(k2 + 1, depth + 1)
                else:
                    r = self.primary(k2, depth)
                    if r is not None:
                        r = (r[0], [r[1]])
                if r is None:
                    return None
                jj, items = r
                v = _apply_format(f.value, [g.value for g in items])
                if v is None:
                    return None
                f = Fold(v, [x for g in items for x in g.frags], True, sum(g.parts for g in items) + 1,
                         sum(g.idents for g in items))
                j = jj
                continue
            if t.k == "O" and t.text in ("(", "[", "*", "/", "-", "%"):
                return None
            return j, f

    def _call_str_arg(self, k):
        """k at '(' of a call with exactly one literal arg -> its content, else None"""
        if self.is_op(k, "(") and self.tok(k + 1) is not None and self.tok(k + 1).k == "S" and \
                self.tok(k + 1).const and self.is_op(k + 2, ")"):
            return self.content(self.tok(k + 1))
        return None

    def primary(self, i, depth):
        t = self.tok(i)
        if t is None:
            return None
        if t.k == "S":
            if not t.const or "\n" in self.text[t.cs:t.ce]:
                return None
            return i + 1, Fold(self.content(t), [t], False, 1, 0)
        if t.k == "I":
            nx = self.tok(i + 1)
            # reverse("...") / reversed(expr)
            if t.text in REVERSE_FUNCS and self.is_op(i + 1, "(") and not (self.py and t.text != "reversed"):
                r = self.sum_expr(self.nxt(i + 2, depth + 1), depth + 1)
                if r is None:
                    return None
                jj, f = r
                jj = self.nxt(jj, depth + 1)
                if not self.is_op(jj, ")"):
                    return None
                return jj + 1, Fold(f.value[::-1], f.frags, True, f.parts, f.idents)
            # fmt.Sprintf / String.format / sprintf(TEMPLATE, args...)
            if t.text in FORMAT_FUNCS and self.is_op(i + 1, "("):
                r = self.args(i + 2, depth + 1)
                if r is None or len(r[1]) < 2:
                    return None
                jj, items = r
                v = _apply_format(items[0].value, [g.value for g in items[1:]])
                if v is None:
                    return None
                return jj, Fold(v, [x for g in items[1:] for x in g.frags], True,
                                sum(g.parts for g in items[1:]) + 1, sum(g.idents for g in items))
            if nx is not None and nx.k == "O" and nx.text in ("(", "."):
                return None
            b = self.bind.get(t.text)
            if b is None:
                return None
            return i + 1, Fold(self.content(b), [b], False, 1, 1)
        if t.k == "O" and t.text == "[":
            # [a, b, c].join(SEP)  (JS / TS)
            r = self.iterable(i, depth)
            if r is None:
                return None
            jj, items = r
            if self.is_op(jj, ".") and self.tok(jj + 1) is not None and self.tok(jj + 1).text == "join":
                sep = self._call_str_arg(jj + 2)
                if sep is None:
                    return None
                return jj + 5, Fold(sep.join(g.value for g in items), [x for g in items for x in g.frags], True,
                                    sum(g.parts for g in items), sum(g.idents for g in items))
            return None
        if t.k == "O" and t.text == "(":
            r = self.sum_expr(self.nxt(i + 1, depth + 1), depth + 1)
            if r is None:
                return None
            jj, f = r
            jj = self.nxt(jj, depth + 1)
            if not self.is_op(jj, ")"):
                return None
            return jj + 1, f
        return None

    def args(self, i, depth):
        """i after '(' -> (index after ')', [Fold])"""
        items = []
        k = self.nxt(i, depth)
        if self.is_op(k, ")"):
            return k + 1, items
        while True:
            r = self.sum_expr(k, depth)
            if r is None:
                return None
            k, f = r
            items.append(f)
            k = self.nxt(k, depth)
            if self.is_op(k, ","):
                k = self.nxt(k + 1, depth)
                if self.is_op(k, ")"):
                    return k + 1, items
                continue
            if self.is_op(k, ")"):
                return k + 1, items
            return None

    def iterable(self, i, depth):
        """[..] / (..) list of constant strings, or reversed(...) / "..."[::-1] -> (index after, [Fold])"""
        t = self.tok(i)
        if t is None:
            return None
        if t.k == "O" and t.text in ("[", "("):
            close = "]" if t.text == "[" else ")"
            items = []
            k = self.nxt(i + 1, depth + 1)
            while True:
                if self.is_op(k, close):
                    return k + 1, items
                r = self.sum_expr(k, depth + 1)
                if r is None:
                    return None
                k, f = r
                items.append(f)
                k = self.nxt(k, depth + 1)
                if self.is_op(k, ","):
                    k = self.nxt(k + 1, depth + 1)
                    continue
                if self.is_op(k, close):
                    return k + 1, items
                return None
        # reversed("...") / "..."[::-1] / a single literal: the characters are the items
        r = self.sum_expr(i, depth)
        if r is None:
            return None
        k, f = r
        f.strong = True
        return self.nxt(k, depth), [f]


def _apply_format(tpl: str, args: list):
    out, ai, pos = [], 0, 0
    for m in _PH.finditer(tpl):
        if ai >= len(args):
            return None
        out.append(tpl[pos:m.start()])
        out.append(args[ai])
        ai += 1
        pos = m.end()
    if ai != len(args):
        return None
    out.append(tpl[pos:])
    return "".join(out)


def collect_bindings(toks, text):
    """name -> S token for names assigned exactly once in the file, to a single constant literal."""
    assigned = Counter()
    lit = {}
    n = len(toks)
    for i, t in enumerate(toks):
        if t.k != "I" or i + 1 >= n:
            continue
        nx = toks[i + 1]
        j = i + 1
        # `name: Type = ` (Python / Kotlin / TS annotations)
        if nx.k == "O" and nx.text == ":" and i + 3 < n and toks[i + 2].k == "I" and toks[i + 3].k == "O" \
                and toks[i + 3].text == "=":
            j = i + 3
            nx = toks[j]
        if nx.k == "O" and nx.text in ("=", ":="):
            if i > 0 and toks[i - 1].k == "O" and toks[i - 1].text in (".", "->", "::"):
                continue    # attribute assignment: obj.name = ...
            assigned[t.text] += 1
            if j + 1 < n and toks[j + 1].k == "S" and toks[j + 1].const and \
                    (j + 2 >= n or toks[j + 2].k == "L" or (toks[j + 2].k == "O" and toks[j + 2].text in (";", ",", "}"))):
                s = toks[j + 1]
                if "\n" not in text[s.cs:s.ce] and len(s.text) == 1:
                    lit[t.text] = s
    return {k: v for k, v in lit.items() if assigned[k] == 1}


def _entropy(s):
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


_PATHISH = re.compile(r"^(?:[\w.-]*/)+[\w.-]*$")
_DOTTED = re.compile(r"^[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)+$")
_WORDY = re.compile(r"^[a-z]+(?:[_-][a-z]+)*$")


def cred_shaped(v: str) -> bool:
    if len(v) < 8 or len(v) > 400 or any(c.isspace() for c in v):
        return False
    if "://" in v or v.startswith(("/", ".", "-", "$", "{", "<", "%")) or _PH.search(v):
        return False
    if _DOTTED.match(v) or (_WORDY.match(v) and not _CONS_RUN.search(v)):
        return False
    if _PATHISH.match(v) and v.count("/") >= 2 and not re.search(r"[A-Z0-9+=]", v):
        return False
    if v.count("|") >= 2 or re.search(r"\(\?|\\[dwsb]|\[\^|[?&][\w.-]+=", v):
        return False                       # regex / alternation list / query string
    if "/" in v and all(re.fullmatch(r"[a-z0-9_.:-]{0,16}", seg) for seg in v.split("/")):
        return False                       # "api/v2/meters": a path / route, not a credential
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]"))
    return (classes >= 2 or (len(v) >= 10 and bool(_CONS_RUN.search(v)))) and _entropy(v) >= 2.8


_CONS_RUN = re.compile(r"[b-df-hj-np-tv-z]{4,}", re.I)


def gibberish(v: str) -> bool:
    """Random-looking rather than words: letters mixed with digits, 3+ character classes, or a run of 4+
    consonants (rare in natural-language identifiers)."""
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]"))
    has_alpha, has_digit = bool(re.search(r"[A-Za-z]", v)), bool(re.search(r"\d", v))
    return (has_alpha and has_digit) or classes >= 3 or bool(_CONS_RUN.search(v))


def is_public_jwt_part(v: str) -> bool:
    """A JWT header ({"alg": ..}) or a well-known RFC 7519 / 7515 example payload: public, never a secret."""
    if not v.startswith("eyJ") or len(v) > 400:
        return False
    try:
        raw = base64.urlsafe_b64decode(v.rstrip(".") + "=" * (-len(v.rstrip(".")) % 4)).decode("utf-8", "replace")
        d = json.loads(raw)
    except Exception:  # noqa: BLE001
        return False
    if not isinstance(d, dict):
        return False
    if ("alg" in d or "typ" in d) and not ({"sub", "iss", "exp"} & set(d)):
        return True
    return d.get("iss") == "joe" or "example.com" in raw


def rescan(prefix: str, value: str) -> bool:
    """Baseline rules on the synthetic line `prefix "value"`: does a hit cover the folded value?"""
    if KNOWN_RE.search(value):
        return True
    m = URL_CRED_RE.search(value)
    if m and _value_ok(m.group(1)):
        return True
    line = prefix + '"' + value + '"'
    lo, hi = len(prefix) + 1, len(prefix) + 1 + len(value)
    for m in KEYWORD_RE.finditer(line):
        # the keyword must sit in the statement prefix (a `password=` inside the folded text is the
        # literal's own business and already scanned by the baseline)
        if m.start() < lo - 1 and m.start(1) < hi and m.end(1) > lo and m.start(1) >= lo - 1 \
                and _value_ok(m.group(1)):
            return True
    return False


PREFIX_MAX = 2000


def stmt_prefix(text: str, start: int) -> str:
    ls = text.rfind("\n", 0, start) + 1
    pre = text[max(ls, start - PREFIX_MAX):start]   # R2-04: minified lines are megabytes long (quadratic otherwise)
    # a value that starts its own line (Python implicit concatenation, `(` on the line above): use the line above
    k = 0
    while pre.strip() in ("", "(", "[") and ls > 0 and k < 2:
        pls = text.rfind("\n", 0, ls - 1) + 1
        pre = text[pls:ls - 1] + " " + pre.strip()
        ls = pls
        k += 1
    for _ in range(4):
        p2 = pre.rstrip()
        if p2.endswith("("):
            p2 = _CALL_TAIL.sub("", p2)      # drop a wrapping call: `[]byte(`, `CredentialValue(`
        elif p2.endswith("["):
            p2 = p2[:-1]
        if p2 == pre:
            break
        pre = p2
    return pre.rstrip() + " "


_SCHEME = re.compile(r"^(?:Bearer|Basic|Token|token|bearer)\s+(\S+)$")


@register("d06_fold")
def d06_fold(ctx, cands, params):
    score = float(params.get("score", 0.85))
    shape = bool(params.get("shape", False))
    shape_score = float(params.get("shape_score", 0.7))
    min_len = int(params.get("min_len", 6))
    max_lines = int(params.get("max_lines", 2))
    max_chars = int(params.get("max_file_chars", 2_000_000))
    stats = Counter()
    for rel, text in ctx.files.items():
        ext = _suffix(rel)
        if ext not in PY_EXT and ext not in CLIKE_EXT and ext not in RB_EXT:
            continue
        if len(text) > max_chars or ("+" not in text and "join" not in text and "[::-1]" not in text
                                     and "everse" not in text and "ormat" not in text and "rev" not in text):
            continue
        if ctx.time_left() < 30:
            break
        toks = tokenize(text, ext)
        bind = collect_bindings(toks, text)
        fo = Folder(text, toks, ext, bind)
        i, n = 0, len(toks)
        prev = None
        while i < n:
            t = toks[i]
            if t.k == "L":
                prev = "L"
                i += 1
                continue
            p = prev
            prev = t.text if t.k in ("O", "I") else t.k
            if p not in START_PREV or t.k not in ("S", "I", "O") or (t.k == "O" and t.text not in ("[", "(")):
                i += 1
                continue
            try:
                r = fo.sum_expr(i, 0)
            except RecursionError:
                r = None
            if r is None:
                i += 1
                continue
            j, f = r
            frags = [x for x in f.frags if x.ce > x.cs]
            if f.parts < 2 and not f.strong:
                i += 1
                continue
            nt = fo.tok(fo.nxt(j, 0))
            if nt is not None and nt.k == "O" and nt.text in (".", "[", "(", "*", "/", "%"):
                i += 1
                continue
            v = f.value
            m = _SCHEME.match(v)
            if m:
                v = m.group(1)                  # "Bearer {}".format(...): judge the credential part
            if len(v) < min_len or not frags:
                i = max(i + 1, j)
                continue
            start = t.s
            end = toks[j - 1].e
            lines = {ctx.line_no(rel, x.cs) for x in frags if start <= x.cs < end}   # bisect, not count
            if len(lines) > max_lines or (len(v) >= 12 and _entropy(v) < 2.5):
                # long multi-line literal blobs (PEM bodies, long tokens) are labelled on their first line only
                i = max(i + 1, j)
                continue
            pre = stmt_prefix(text, start)
            hit = rescan(pre, v)
            if hit and (any(c.isspace() for c in v.strip()) and not KNOWN_RE.search(v)):
                hit = False
            if hit and ("://" in v and not URL_CRED_RE.search(v) or v.startswith("/")):
                hit = False
            sc = score
            reordered = v != "".join(fo.content(x) for x in frags)
            if not hit and shape and (f.parts >= 2 or reordered) and cred_shaped(v) and gibberish(v) and (f.strong or (
                    f.idents == 0 and all(not any(ch.isspace() for ch in fo.content(x)) for x in frags))):
                hit, sc = True, shape_score
            if not hit:
                i = max(i + 1, j)
                continue
            group = f"d06:{rel}:{start}"
            seen = set()
            for x in frags:
                if (x.cs, x.ce) in seen:
                    continue
                seen.add((x.cs, x.ce))
                c = text[x.cs:x.ce]
                if len(c) < 3 or is_public_jwt_part(c):
                    continue
                cands.append(ctx.candidate(rel, x.cs, x.ce, kind="secret", score=sc, source="d06_fold",
                                           group=group, features={"folded_len": len(v), "parts": f.parts}))
                stats["frags"] += 1
            stats["folds"] += 1
            i = max(i + 1, j)
    return cands
