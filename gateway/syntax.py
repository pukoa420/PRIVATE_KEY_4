"""File-type helpers for the masker's integrity guards.

The scorer re-parses .py, .json, .toml, .yaml/.yml and .js/.mjs/.cjs after replacing every placeholder
with the literal 0. For .py / .json / .toml we can run the very same stdlib parser and verify exactly;
for YAML and JS (no stdlib parser, none in the image) we use lexical rules:
  * js_literal_regions(): string / template / comment contents, where any replacement by 0 keeps the syntax
  * yaml_quoted_regions(): quoted scalars on one line (delimiter positions must stay intact)
"""
from __future__ import annotations

import ast
import bisect
import json
import re
import warnings

try:
    import tomllib  # Python >= 3.11
except ImportError:  # pragma: no cover
    tomllib = None

PARSE_TYPES = {".py": "py", ".json": "json", ".toml": "toml", ".yml": "yaml", ".yaml": "yaml",
               ".js": "js", ".mjs": "js", ".cjs": "js"}


def file_type(rel: str) -> str | None:
    dot = rel.rfind(".")
    if dot < 0 or "/" in rel[dot:]:
        return None
    return PARSE_TYPES.get(rel[dot:].lower())


# ------------------------------------------------------------------ exact stdlib checks

# *_err(text) -> None when the text parses, else the 1-based line of the error (0 = unknown)

def _py_err(text: str):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(text)
        return None
    except SyntaxError as e:
        return int(e.lineno or 0)
    except Exception:  # noqa: BLE001  ValueError (NUL bytes), RecursionError, MemoryError, ...
        return 0


def _json_err(text: str):
    try:
        json.loads(text)
        return None
    except json.JSONDecodeError as e:
        return int(e.lineno or 0)
    except Exception:  # noqa: BLE001
        return 0


_TOML_LINE = re.compile(r"line (\d+)")


def _toml_err(text: str):
    try:
        tomllib.loads(text)
        return None
    except Exception as e:  # noqa: BLE001
        ln = getattr(e, "lineno", None)
        if ln is None:
            m = _TOML_LINE.search(str(e))
            ln = int(m.group(1)) if m else 0
        return int(ln)


ERRORS = {"py": _py_err, "json": _json_err}
if tomllib is not None:
    ERRORS["toml"] = _toml_err
CHECKERS = {k: (lambda f: (lambda text: f(text) is None))(f) for k, f in ERRORS.items()}


# ------------------------------------------------------------------ JS lexer

_JS_TOKEN = re.compile(r"""
  (?P<ws>\s+)
| (?P<lc>//[^\n]*)
| (?P<bc>/\*.*?(?:\*/|\Z))
| (?P<sq>'(?:[^'\\\n]|\\.)*(?:'|(?=\n)|\Z))
| (?P<dq>"(?:[^"\\\n]|\\.)*(?:"|(?=\n)|\Z))
| (?P<num>\d[\w$]*(?:\.\d+)?)
| (?P<id>[A-Za-z_$\u0080-\U0010ffff][\w$\u0080-\U0010ffff]*)
| (?P<op>.)
""", re.S | re.X)
_JS_TPL_CHUNK = re.compile(r"(?:[^`\\$]|\\.|\$(?!\{))*", re.S)
_JS_REGEX_LIT = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[A-Za-z]*")
_JS_REGEX_PREV_OP = set("(,=:[!&|?{};+-*%<>~^")
_JS_REGEX_PREV_KW = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw",
                     "yield", "await", "instanceof"}


def js_literal_regions(text: str) -> list:
    """Sorted (start, end, exact) ranges whose content may be replaced by 0: string contents, template
    text (not the ${...} expressions), comment bodies (exact=False: any sub-span), and numeric literals
    (exact=True: only the whole token, a partial number could become a legacy octal like 0123)."""
    regions = []
    _js_lex(text, 0, regions, False, 0)
    regions.sort()
    return regions


def _js_template(text: str, i: int, regions: list, level: int) -> int:
    """i: index after the opening backtick -> index after the closing one."""
    n = len(text)
    while True:
        j = _JS_TPL_CHUNK.match(text, i).end()
        if j > i:
            regions.append((i, j, False))
        if j >= n:
            return n
        if text[j] == "`":
            return j + 1
        if text.startswith("${", j) and level < 50:
            i = _js_lex(text, j + 2, regions, True, level + 1)
        else:                                   # lone trailing backslash / nesting too deep
            return n


def _js_lex(text: str, i: int, regions: list, in_expr: bool, level: int) -> int:
    n = len(text)
    depth = 0
    prev_kind, prev_text = "op", ("{" if in_expr else ";")   # a regex literal may follow
    match = _JS_TOKEN.match
    while i < n:
        m = match(text, i)
        if m is None:  # cannot happen (op matches any char) but never loop forever
            i += 1
            continue
        kind = m.lastgroup
        s, e = m.span()
        if kind == "ws":
            i = e
            continue
        if kind == "op":
            ch = text[s]
            if ch == "`":
                i = _js_template(text, e, regions, level)
                prev_kind, prev_text = "lit", "`"
                continue
            if ch == "/" and ((prev_kind == "op" and prev_text in _JS_REGEX_PREV_OP)
                              or (prev_kind == "id" and prev_text in _JS_REGEX_PREV_KW)):
                r = _JS_REGEX_LIT.match(text, s)
                if r:
                    i = r.end()
                    prev_kind, prev_text = "lit", "/"
                    continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                if in_expr and depth == 0:
                    return e                    # end of a template ${...}
                depth -= 1
            prev_kind, prev_text = "op", ch
        elif kind == "lc":
            regions.append((s + 2, e, False))
        elif kind == "bc":
            regions.append((s + 2, e - 2 if text.endswith("*/", s + 2, e) else e, False))
        elif kind in ("sq", "dq"):
            q = text[s]
            closed = e - s >= 2 and text[e - 1] == q
            regions.append((s + 1, e - 1 if closed else e, False))
            prev_kind, prev_text = "lit", q
        elif kind == "num":
            regions.append((s, e, True))
            prev_kind, prev_text = "lit", "0"
        else:  # id
            prev_kind, prev_text = "id", m.group(0)
        i = e
    return n


_PY_TOKEN = re.compile(r"""
  (?P<ws>\s+)
| (?P<cm>\#[^\n]*)
| (?P<tq>(?P<tp>[rRbBuUfFtT]{0,2})(?:'''(?:[^\\]|\\.)*?(?:'''|\Z)|\"\"\"(?:[^\\]|\\.)*?(?:\"\"\"|\Z)))
| (?P<sq>(?P<sp>[rRbBuUfFtT]{0,2})(?:'(?:[^'\\\n]|\\.)*(?:'|(?=\n)|\Z)|"(?:[^"\\\n]|\\.)*(?:"|(?=\n)|\Z)))
| (?P<num>\.?\d[\w.]*)
| (?P<id>[^\W\d]\w*)
| (?P<op>.)
""", re.S | re.X)


def py_literal_regions(text: str) -> list:
    """Sorted (start, end, exact) ranges of string contents and comment bodies (exact=False) and numeric
    literals (exact=True: whole token only) in Python source; replacing a span inside them by 0 keeps the
    syntax (except inside f-string {expressions}, which the parse verification catches)."""
    regions = []
    i, n = 0, len(text)
    match = _PY_TOKEN.match
    while i < n:
        m = match(text, i)
        if m is None:
            i += 1
            continue
        kind = m.lastgroup
        s, e = m.span()
        if kind == "cm":
            regions.append((s + 1, e, False))
        elif kind in ("tq", "tp"):
            q = len(m.group("tp") or "")
            closed = e - s >= q + 6 and text[e - 3:e] == text[s + q:s + q + 3]
            regions.append((s + q + 3, e - 3 if closed else e, False))
        elif kind in ("sq", "sp"):
            q = len(m.group("sp") or "")
            closed = e - s >= q + 2 and text[e - 1] == text[s + q]
            regions.append((s + q + 1, e - 1 if closed else e, False))
        elif kind == "num":
            regions.append((s, e, True))
        i = e
    return regions


def covered(regions: list, s: int, e: int, starts: list | None = None) -> bool:
    """True if [s, e) lies inside one region (sorted, non-overlapping (start, end, exact) triples);
    an exact region only admits exactly its own span."""
    if starts is None:
        starts = [r[0] for r in regions]
    k = bisect.bisect_right(starts, s) - 1
    if k < 0:
        return False
    rs, re_, exact = regions[k]
    if exact:
        return s == rs and e == re_
    return rs <= s and e <= re_


# ------------------------------------------------------------------ YAML line lexer

_YAML_SCALAR_START_PREV = set(" \t[{,")


def yaml_quoted_regions(line: str) -> list:
    """(open_idx, close_idx) of quoted scalars on a single YAML line; close_idx = len(line) if unterminated.
    Quotes only open a scalar where a scalar may start (line start, after ': ', '- ', '[', '{', ',')."""
    out = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break  # comment
        if ch in "'\"" and (i == 0 or line[i - 1] in _YAML_SCALAR_START_PREV or line[:i].strip() == ""):
            j = i + 1
            while j < n:
                c = line[j]
                if ch == '"' and c == "\\":
                    j += 2
                    continue
                if c == ch:
                    if ch == "'" and j + 1 < n and line[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            out.append((i, min(j, n)))
            i = j + 1
            continue
        i += 1
    return out
