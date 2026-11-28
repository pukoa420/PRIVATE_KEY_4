"""R2: per-source / per-kind thresholds (the pipeline itself has one global threshold).

  r2_thresholds   for every undecided candidate, the effective threshold is the LOWEST threshold among
                  its sources (`by_source`, missing sources use `default`), raised to at least
                  `by_kind[kind]` if given. Below it the candidate gets decision "keep" (reason in
                  features["r2_thr"]); at or above it nothing changes, so the global threshold still applies.

params:
  default    threshold for sources not listed (default: the config threshold)
  by_source  {"d12_comment_secrets": 0.7, ...}
  by_kind    {"password": 0.6, ...}
"""
from __future__ import annotations

from gateway.registry import register


@register("r2_thresholds")
def r2_thresholds(ctx, cands, params):
    default = float(params.get("default", ctx.config.get("threshold", 0.5)))
    by_source = {k: float(v) for k, v in (params.get("by_source") or {}).items()}
    by_kind = {k: float(v) for k, v in (params.get("by_kind") or {}).items()}
    for c in cands:
        if c.decision:
            continue
        srcs = c.sources or [""]
        thr = min(by_source.get(s, default) for s in srcs)
        if c.kind in by_kind:
            thr = max(thr, by_kind[c.kind])
        if c.score < thr:
            c.decision = "keep"
            c.features["r2_thr"] = round(thr, 3)
    return cands
