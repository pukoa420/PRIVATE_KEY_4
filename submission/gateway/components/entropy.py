"""Shannon-entropy token generator (starter/detectors.py `entropy_spans`), optional component.

  entropy   every run of [A-Za-z0-9+/=_-] of at least min_len chars whose entropy is above threshold
"""
from __future__ import annotations

import math
import re
from collections import Counter

from gateway.registry import register

_TOKEN_CACHE: dict = {}


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def token_re(min_len: int, charset: str):
    key = (min_len, charset)
    rx = _TOKEN_CACHE.get(key)
    if rx is None:
        rx = _TOKEN_CACHE[key] = re.compile(f"[{charset}]{{{int(min_len)},}}")
    return rx


@register("entropy")
def entropy(ctx, cands, params):
    """params: threshold (3.5), min_len (16), max_len (0 = no limit), score (0.6), kind ("secret"),
    charset (regex char class body, default the starter's A-Za-z0-9+/=_\\-)."""
    thr = float(params.get("threshold", 3.5))
    min_len = int(params.get("min_len", 16))
    max_len = int(params.get("max_len", 0))
    score = float(params.get("score", 0.6))
    kind = params.get("kind", "secret")
    rx = token_re(min_len, params.get("charset", r"A-Za-z0-9+/=_\-"))
    min_distinct = 2 ** thr            # entropy <= log2(#distinct chars): cheap pre-filter
    for rel, text in ctx.files.items():
        for m in rx.finditer(text):
            tok = m.group(0)
            if max_len and len(tok) > max_len:
                continue
            if len(set(tok)) <= min_distinct:
                continue
            h = shannon(tok)
            if h > thr:
                cands.append(ctx.candidate(rel, m.start(), m.end(), kind=kind, score=score, source="entropy",
                                           features={"entropy": round(h, 3)}))
    return cands
