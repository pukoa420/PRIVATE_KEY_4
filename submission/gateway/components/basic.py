"""Generic list utilities.

  dedupe            merge candidates with the same (file, start, end): sources union, max score,
                    "mask" beats "keep", groups of merged items are unified
  propagate_values  every value that will be masked is also proposed at its other exact occurrences
                    in the repo (whole-token matches only), grouped with the original
"""
from __future__ import annotations

import hashlib
import re

from gateway.pipeline import is_selected
from gateway.registry import register


class _UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        p = self.p
        while p.get(x, x) != x:
            p[x] = p.get(p[x], p[x])
            x = p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[rb] = ra


@register("dedupe")
def dedupe(ctx, cands, params):
    out, index = [], {}
    uf = _UF()
    for c in cands:
        k = (c.file, c.start, c.end)
        j = index.get(k)
        if j is None:
            index[k] = len(out)
            out.append(c)
            continue
        d = out[j]
        for s in c.sources:
            if s not in d.sources:
                d.sources.append(s)
        if (d.kind in ("", "unknown")) and c.kind not in ("", "unknown"):
            d.kind = c.kind
        d.score = max(d.score, c.score)
        for fk, fv in c.features.items():
            d.features.setdefault(fk, fv)
        if "mask" in (c.decision, d.decision):
            d.decision = "mask"
        elif "keep" in (c.decision, d.decision):
            d.decision = "keep"
        if c.group and d.group and c.group != d.group:
            uf.union(d.group, c.group)
        elif c.group and not d.group:
            d.group = c.group
    if uf.p:
        for c in out:
            if c.group:
                c.group = uf.find(c.group)
    return out


_WORD = re.compile(r"\w")
_WORDS = re.compile(r"\w+")


@register("propagate_values")
def propagate_values(ctx, cands, params):
    """params: min_len (8), threshold (config threshold), max_values (5000), min_anchor (3).

    Linear: each value is indexed by its longest \\w+ run (the anchor); every \\w+ run of every file is
    looked up in that index and the full value is compared around it. Only whole-token occurrences
    (no word character glued to either end) are proposed."""
    min_len = int(params.get("min_len", 8))
    thr = float(params.get("threshold", ctx.config.get("threshold", 0.5)))
    max_values = int(params.get("max_values", 5000))
    min_anchor = int(params.get("min_anchor", 3))
    seeds = {}
    for c in cands:
        if len(c.value) >= min_len and "\n" not in c.value and c.value.strip() == c.value \
                and is_selected(c, thr) and c.value not in seeds:
            seeds[c.value] = c
    if not seeds:
        return cands
    anchors: dict = {}
    for v in sorted(seeds, key=len, reverse=True)[:max_values]:
        best = max(_WORDS.finditer(v), key=lambda m: m.end() - m.start(), default=None)
        if best is None or best.end() - best.start() < min_anchor:
            continue
        anchors.setdefault(best.group(0), []).append((v, best.start()))
    have = {(c.file, c.start, c.end) for c in cands}
    for rel, text in ctx.files.items():
        n = len(text)
        for m in _WORDS.finditer(text):
            hits = anchors.get(m.group(0))
            if not hits:
                continue
            for v, off in hits:
                s = m.start() - off
                e = s + len(v)
                if s < 0 or e > n or (rel, s, e) in have or not text.startswith(v, s):
                    continue
                if (s > 0 and _WORD.match(v[0]) and _WORD.match(text[s - 1])) or \
                        (e < n and _WORD.match(v[-1]) and _WORD.match(text[e])):
                    continue
                _add(ctx, cands, have, seeds[v], rel, s, e)
    return cands


def _add(ctx, cands, have, src, rel, s, e):
    if not src.group:
        src.group = "val:" + hashlib.sha1(src.value.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    c = ctx.candidate(rel, s, e, kind=src.kind, score=src.score, source="propagate_values",
                      group=src.group, decision=src.decision)
    c.sources = list(src.sources) + ["propagate_values"]
    cands.append(c)
    have.add((rel, s, e))
