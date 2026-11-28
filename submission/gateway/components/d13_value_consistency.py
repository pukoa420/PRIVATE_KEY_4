"""D-13 value consistency: one value, one verdict across the repo.

A secret value often appears more than once (a runbook names the same password twice, a test repeats the
fixture). Each occurrence is judged on its own context, so one may pass the threshold while another one is
kept back; the kept occurrence then leaks the value anyway. This step makes the verdict per value:

  d13_value_consistency   every candidate (decided "keep" or undecided below threshold) whose exact value is
                          also selected for masking at another span is switched to "mask" and grouped with it.
                          Values shorter than `min_len` (default 6) are left alone (short words recur by chance).
                          Run it last (after calibration); `propagate_values` may follow to also cover exact
                          occurrences that no generator proposed.
"""
from __future__ import annotations

import hashlib

from gateway.pipeline import is_selected
from gateway.registry import register


@register("d13_value_consistency")
def d13_value_consistency(ctx, cands, params):
    min_len = int(params.get("min_len", 6))
    thr = float(params.get("threshold", ctx.config.get("threshold", 0.5)))
    kinds = set(params.get("kinds") or [])
    masked = {}
    for c in cands:
        if len(c.value) >= min_len and "\n" not in c.value and is_selected(c, thr) \
                and (not kinds or c.kind in kinds):
            masked.setdefault(c.value, c)
    if not masked:
        return cands
    for c in cands:
        src = masked.get(c.value)
        if src is None or src is c or is_selected(c, thr):
            continue
        if not src.group:
            src.group = "val:" + hashlib.sha1(src.value.encode("utf-8", "surrogateescape")).hexdigest()[:16]
        c.decision = "mask"
        c.group = c.group or src.group
        c.features["d13_consistent"] = 1
        if "d13_value_consistency" not in c.sources:
            c.sources = list(c.sources) + ["d13_value_consistency"]
    return cands
