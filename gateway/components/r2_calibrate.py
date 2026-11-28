"""R2-02: score calibration across generators, then per-kind thresholds (hand-set, not fitted).

Every generator scores on its own scale (d02 keyword tiers, d04 randomness, d08 config shapes, d11 password
shapes, d12 comments, ...): a 0.8 from one does not mean what a 0.8 from another means. This step maps each
source's raw score onto one common scale with a small hand-set piecewise-linear table per source family (optionally
per kind and per sub-type, e.g. the d11 password-shape class), and then decides every still-undecided candidate
with a threshold per kind.

  r2_calibrate   for every candidate with decision "": cal = max over its sources of table(source)(score)
                 (no table: identity); features["r2_cal"] = cal; c.score = cal;
                 decision "mask" if cal >= by_kind.get(kind, default) else "keep".
                 Candidates already decided (vendor formats forced to mask, FP filters, corroboration keeps, ...)
                 are untouched, except with `revisit_corr`: a corroboration keep (features["r2_corr"]) whose
                 calibrated score from a SUB-TYPE table ("F/S" keys; identity and family-wide tables do not
                 count) reaches `revisit_corr` is handed back to the per-kind threshold (a calibrated sub-type
                 vouches for a lone candidate).

Table lookup for a source of family F, kind K and sub-type S (the feature named in `subtypes[F]`):
"F/S:K", "F/S", "F:K", "F"; the first one present wins.

params:
  families   {source: family} (default: kw = keyword_assign + d02_kw, d11 = d11_pw_*, d12c / d12p = d12 comments /
             cluster partners; any other source is its own family)
  subtypes   {family: feature name} (default {"d11": "pw_shape"})
  map        {key: [[raw, cal], ...]} knots, linear in between, flat outside
  default    threshold for kinds not listed (default: the config threshold)
  by_kind    {kind: threshold}
  revisit_corr  explicit calibrated score at which a corroboration keep is reconsidered (default: never)
"""
from __future__ import annotations

from gateway.registry import register

DEFAULT_FAMILIES = {
    "keyword_assign": "kw", "d02_kw": "kw",
    "d11_pw_assign": "d11", "d11_pw_trigger": "d11", "d11_pw_literal": "d11", "d11_pw_rescore": "d11",
    "d12_comment_secrets": "d12c", "d12_cluster_partners": "d12p",
}
DEFAULT_SUBTYPES = {"d11": "pw_shape"}


def family_of(sources, families=None) -> str:
    fam = families or DEFAULT_FAMILIES
    names = sorted({fam.get(s, s) for s in sources or [""]})
    return "+".join(names)


def _interp(knots, x: float) -> float:
    if not knots:
        return x
    if x <= knots[0][0]:
        return float(knots[0][1])
    for (x0, y0), (x1, y1) in zip(knots, knots[1:]):
        if x <= x1:
            return float(y0) if x1 == x0 else float(y0 + (y1 - y0) * (x - x0) / (x1 - x0))
    return float(knots[-1][1])


def _table(maps: dict, fam: str, kind: str, sub, subtype_only: bool = False):
    keys = ([f"{fam}/{sub}:{kind}", f"{fam}/{sub}"] if sub else []) + ([] if subtype_only else [f"{fam}:{kind}", fam])
    for k in keys:
        if k in maps:
            return maps[k]
    return None


def calibrate_value(score: float, sources, kind: str = "", params: dict | None = None, features: dict | None = None,
                    explicit_only: bool = False) -> float:
    """Max over sources of the source's table applied to score.

    explicit_only: only sub-type tables ("F/S..." keys) count; -1.0 if no source has one (used to vouch for lone
    candidates: a family-wide table never re-admits what the corroboration rule kept back)."""
    params = params or {}
    fam = dict(DEFAULT_FAMILIES)
    fam.update(params.get("families") or {})
    subtypes = dict(DEFAULT_SUBTYPES)
    subtypes.update(params.get("subtypes") or {})
    maps = params.get("map") or {}
    features = features or {}
    vals = []
    for s in sources or [""]:
        f = fam.get(s, s)
        sub = features.get(subtypes[f]) if f in subtypes else None
        t = _table(maps, f, kind, sub, subtype_only=explicit_only)
        if t is None and explicit_only:
            continue
        vals.append(_interp(t, score))
    if not vals:
        return -1.0 if explicit_only else score
    return max(vals)


def threshold_for(kind: str, params: dict, default: float) -> float:
    return float((params.get("by_kind") or {}).get(kind, params.get("default", default)))


@register("r2_calibrate")
def r2_calibrate(ctx, cands, params):
    default = float(params.get("default", ctx.config.get("threshold", 0.5)))
    revisit = params.get("revisit_corr")
    for c in cands:
        if c.decision == "keep" and revisit is not None and "r2_corr" in c.features:
            if calibrate_value(c.score, c.sources, c.kind, params, c.features, explicit_only=True) >= float(revisit):
                c.decision = ""
                c.features["r2_corr_revisited"] = 1
        if c.decision:
            continue
        cal = calibrate_value(c.score, c.sources, c.kind, params, c.features)
        c.features["r2_raw"] = round(c.score, 4)
        c.features["r2_cal"] = round(cal, 4)
        c.score = cal
        c.decision = "mask" if cal >= threshold_for(c.kind, params, default) else "keep"
    return cands
