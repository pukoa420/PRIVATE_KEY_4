"""R2: corroboration rule for the broad (noisy) credential generators.

The broad generators (keyword grammars, config-key shape rules, keyword-free randomness, password-shape
assignments, cluster partners) each find secrets the others miss, but each also hits many decoys alone.
A span that two INDEPENDENT ideas propose (same file/start/end after dedupe) is much more likely a secret.

  r2_corroborate   for every undecided candidate whose sources all belong to `noisy` families: if it is
                   proposed by fewer than `min_families` distinct families (and its score is below
                   `strong_score`), set decision "keep" (features["r2_corr"] = number of families).
                   Candidates with any source outside the noisy families are untouched (vendor formats,
                   PEM, PII, hosts/IPs, decoders, folding, sinks, comments, url credentials).

params:
  families      {source: family}; default groups keyword_assign + d02_kw as one idea ("kw") and the
                d11_pw_* generators as one idea ("d11"); unlisted sources are their own family
  noisy         list of family names (default kw, d04_random, d08_config_parse, d11, d12_cluster_partners)
  min_families  2
  strong_score  a lone noisy candidate at or above this score passes anyway (default 2.0 = never)
  silent        noisy families that are judged but never count as an opinion (default none)
"""
from __future__ import annotations

from gateway.registry import register

DEFAULT_FAMILIES = {
    "keyword_assign": "kw", "d02_kw": "kw",
    "d11_pw_assign": "d11", "d11_pw_trigger": "d11",
}
DEFAULT_NOISY = ["kw", "d04_random", "d08_config_parse", "d11", "d12_cluster_partners"]


@register("r2_corroborate")
def r2_corroborate(ctx, cands, params):
    fam = dict(DEFAULT_FAMILIES)
    fam.update(params.get("families") or {})
    noisy = set(params.get("noisy", DEFAULT_NOISY))
    need = int(params.get("min_families", 2))
    strong = float(params.get("strong_score", 2.0))
    silent = set(params.get("silent", []))      # noisy families that never count as a second opinion
    for c in cands:
        if c.decision or not c.sources:
            continue
        fams = {fam.get(s, s) for s in c.sources}
        if not fams <= noisy:
            continue
        if len(fams - silent) < need and c.score < strong:
            c.decision = "keep"
            c.features["r2_corr"] = len(fams)
    return cands
