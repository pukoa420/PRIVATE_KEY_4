"""D-13 user/password pairs: the password is the member of a (user, password) pair, located by position.

Human passwords are often not next to any password keyword, but next to the user name they belong to:

  d13_pw_pairs
    call   positional string arguments of a connect / login / auth call, e.g. connect(user, pw, db) or
           connect(host, port, user, pw): the string literals after the last numeric argument (or all of them)
           are read as (user, password, ...); the second one is the password. Keyword arguments are ignored
           (other generators handle `password=`), and so are calls with fewer than two such literals.
    prose  a line with a login word (log in, login, sign in, credentials, ...) that names a pair
           `user` / `pw`, `user` with `pw`, or (bare, after a colon) user / pw: the second member is masked.
  Only the password member is proposed; the user name and further arguments (database names) stay.
"""
from __future__ import annotations

import re

from gateway.registry import register

_CALL_NAME = re.compile(r"(?i)(?:conn|connect|login|logon|log_in|signin|sign_in|authenticat|auth|session|bind)")
_CALL = re.compile(r"\b([A-Za-z_][\w.]*)\s*\(")
_ARG = re.compile(r"""\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[+-]?\d+(?:\.\d+)?|[^,()"'\n]+)\s*(,|\))""")

_LOGIN_WORD = re.compile(r"(?i)\b(?:log(?:ged)?[ -]?in|logon|sign[ -]?in|credentials?|creds|account)\b")
_TICK_PAIR = re.compile(r"`([^`\s]{1,64})`\s*(?:/|with|and|,)\s*`([^`\n]{3,128})`")
_BARE_PAIR = re.compile(r"(?i)(?:log(?:ged)?[ -]?in|logon|sign[ -]?in|credentials?|creds|account)\s*(?:is|was)?\s*:\s*"
                        r"([\w.@+\-]{1,64})\s*/\s*(\S{3,128})")

_BAD = re.compile(r"^(?:[\w.\-]*\.(?:com|net|org|io|local|internal)|localhost|\d+(?:\.\d+)*|[A-Z_]+)$")


def _ok(v: str) -> bool:
    if len(v) < 3 or "\n" in v or v.strip() != v:
        return False
    if _BAD.match(v) or v.startswith(("$", "{", "<", "%")) or "${" in v:
        return False
    if v.lower() in {"password", "passwd", "secret", "changeme", "none", "null", "xxx", "***", "redacted"}:
        return False
    return True


def _calls(text):
    for m in _CALL.finditer(text):
        name = m.group(1).rsplit(".", 1)[-1]
        if not _CALL_NAME.search(name):
            continue
        i = m.end()
        args = []
        for _ in range(8):
            a = _ARG.match(text, i)
            if not a:
                args = None
                break
            tok = a.group(1)
            args.append((tok, a.start(1), a.end(1)))
            i = a.end()
            if a.group(2) == ")":
                break
        if not args:
            continue
        last_num = -1
        for k, (tok, _s, _e) in enumerate(args):
            if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", tok):
                last_num = k
        rest = args[last_num + 1:]
        if any(tok[0] not in "\"'" for tok, _s, _e in rest[:2]) or len(rest) < 2:
            continue
        tok, s, e = rest[1]
        yield s + 1, e - 1


@register("d13_pw_pairs")
def d13_pw_pairs(ctx, cands, params):
    score = float(params.get("score", 0.9))
    do_calls = params.get("calls", True)
    do_prose = params.get("prose", True)
    for rel, text in ctx.files.items():
        spans = []
        if do_calls:
            spans += [(s, e, "call") for s, e in _calls(text)]
        if do_prose and _LOGIN_WORD.search(text):
            for lm in _LOGIN_WORD.finditer(text):
                ls, le = ctx.line_bounds(rel, lm.start())
                line = text[ls:le]
                for m in _TICK_PAIR.finditer(line):
                    if m.start() >= lm.start() - ls - 5:
                        spans.append((ls + m.start(2), ls + m.end(2), "tick"))
                for m in _BARE_PAIR.finditer(line):
                    s, e = ls + m.start(2), ls + m.end(2)
                    while e > s and text[e - 1] in ".,;:)":
                        e -= 1
                    spans.append((s, e, "bare"))
        seen = set()
        for s, e, why in spans:
            if (s, e) in seen:
                continue
            seen.add((s, e))
            v = text[s:e]
            if not _ok(v):
                continue
            c = ctx.candidate(rel, s, e, kind="password", score=score, source="d13_pw_pairs",
                              features={"pair": why})
            cands.append(c)
    return cands
