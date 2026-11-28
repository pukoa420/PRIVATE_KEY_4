"""R2-H: engine-agnostic hybrid router. Mellum2 judges only the genuinely uncertain part of ANY candidate list.

  r2h_route   one step, put after the deterministic engine (generators + scorers + filters). It reads only
              the generic Candidate fields (score, kind, sources, decision, value), so it works on top of any
              engine whose scores mean "higher = more likely a secret" with the config threshold as the cut.

What it does, in order:

1. Band. An undecided candidate (decision == "") is uncertain when low <= score <= high, its value is one line,
   and it has none of the `protect_sources` (strong formats: known token prefixes, PEM bodies, URL credentials)
   and none of the `protect_kinds`. Everything else is left to the engine.
2. Dedupe by value. All band occurrences of one value form one question (asked once, the verdict applies to every
   occurrence). A value that also has a confident occurrence outside the band (score > high, not "keep") is not
   asked: the confident occurrence decides, and with `follow_confident` the band copies follow it.
3. Priority = expected points. For each value: P(secret) is estimated from the score with a monotone
   piecewise-linear calibration (`calib`, hand-set), raised when several independent sources agree. The expected
   gain of a verdict is the chance that the engine's default is wrong, i.e. (1 - p) for a value the engine masks
   and p for one it leaves, times a kind weight and a small bonus for repeated values (one wrong decision costs
   every occurrence). Highest first, so the simulated official budget goes where it moves the most points.
4. Prompt: the H-01 few-shot prompt (best judged prompt of round 1: SAFE/SECRET examples, the line before, the
   line itself and the line after), answer `N: SECRET|SAFE`, thinking ON (the official endpoint thinks).
5. Apply. SECRET -> secret_score, SAFE -> safe_score, each only inside its trust band (`trust_safe_max`: a SAFE is
   not applied above this prior score; `trust_secret_min`: a SECRET is not applied below it). The asked band and
   the applied band are separate, so the applied band can be tuned with `--mellum replay` (same prompts).
6. Smart fallback for values without a verdict (budget, pool, unparseable):
     "prior"   keep the engine's score (fail closed for what the engine masks);
     "mask"    mask every unanswered band value;
     "calib"   (default) learn from this repo's own answers: the answered values are grouped by bucket
               (kind + source set); a bucket with >= calib_min answers whose SAFE share is >= calib_safe gets its
               unanswered values demoted below the threshold, one whose SECRET share is >= calib_secret gets them
               masked; any other bucket keeps the prior. Unanswered is never read as SAFE by itself.

Without Mellum (ctx.mellum is None) the step only applies the fallback "prior", i.e. changes nothing.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from gateway.pipeline import log
from gateway.registry import register

# --------------------------------------------------------------------------------------------------- prompt
# Same text and item format as H-01 (gateway/components/h01_verify2.py on exp/H-01-verify-v2); with the same
# prompt_version an identical batch is a cache hit.

PROMPT_HEADER = """You review values found in a source code repository before the code is sent to an external AI service.
For each numbered candidate decide whether the exact quoted value must be hidden.

SECRET = a real credential or private data: password, passphrase, API key, access token, signing or session
secret, private key material, a credential inside a URL, an internal hostname or private IP address, personal
data of a real person (name, personal email, phone number, IBAN). A value stays SECRET when it is base64 or hex
encoded, split, stored under an unusual variable name, or only mentioned in a comment.
SAFE = not sensitive: hashes and digests (git commit ids, sha256/sha512 checksums, integrity fields), UUIDs and
request ids, version numbers, file paths and URL paths, public hostnames, variable and environment variable
names, template placeholders, documented example values, public keys and certificates, publishable or site
keys, OAuth client ids, pagination cursors, campaign, product or resource names.

Examples (not part of the task):
value 'c0ffee12d4e5f60718293a4b5c6d7e8f90a1b2c3' in `git checkout c0ffee12d4e5f60718293a4b5c6d7e8f90a1b2c3` -> SAFE
value '3f2b8c1e-9d4a-4e7b-a1c2-5d6e7f8a9b0c' in `"requestId": "3f2b8c1e-9d4a-4e7b-a1c2-5d6e7f8a9b0c"` -> SAFE
value 'autumn-promo-2025' in `campaign_slug: autumn-promo-2025` -> SAFE
value 'api.github.com' in `BASE = "https://api.github.com/repos"` -> SAFE
value '<your-token-here>' in `token: <your-token-here>` -> SAFE
value 'Xk9vQ2mT7pLr4wZs8bNe' in `relay_phrase: 'Xk9vQ2mT7pLr4wZs8bNe'` -> SECRET
value 'cGFzc3dvcmQ6aHVudGVyMjAyNQ==' in `AUTH_BLOB=cGFzc3dvcmQ6aHVudGVyMjAyNQ==` -> SECRET
value 'qmzvtrkwplxbdhgn' in `# temp admin login is qmzvtrkwplxbdhgn` -> SECRET
value 'db-primary.corp.internal' in `host = "db-primary.corp.internal"` -> SECRET

Answer with exactly one line per candidate, `N: SECRET` or `N: SAFE`, nothing else.

"""


def _clip(line: str, col: int, width: int) -> str:
    line = line.rstrip("\r")
    if len(line) <= width:
        return line
    lo = max(0, min(col - width // 3, len(line) - width))
    return line[lo:lo + width]


def make_item(ctx, c, width: int = 160) -> dict:
    """value + 3 context lines (previous, the line itself, next), each clipped around the value."""
    text = ctx.files[c.file]
    ls, le = ctx.line_bounds(c.file, c.start)
    col = c.start - ls
    prev_line = next_line = ""
    if ls > 0:
        ps, pe = ctx.line_bounds(c.file, ls - 1)
        prev_line = _clip(text[ps:pe], col, width)
    if le < len(text):
        ns, ne = ctx.line_bounds(c.file, le + 1)
        next_line = _clip(text[ns:ne], col, width)
    return {"file": c.file, "value": c.value[:120], "line": _clip(text[ls:le], col, width),
            "prev": prev_line, "next": next_line}


def build_prompt(items, header: str = PROMPT_HEADER) -> str:
    out = [header]
    cur = None
    for n, it in enumerate(items, 1):
        if it["file"] != cur:
            out.append(f"file: {it['file']}\n")
            cur = it["file"]
        out.append(f"{n}: value {it['value']!r}\n")
        if it.get("prev", "").strip():
            out.append(f"   | {it['prev']}\n")
        out.append(f"   > {it['line']}\n")
        if it.get("next", "").strip():
            out.append(f"   | {it['next']}\n")
    return "".join(out)


# --------------------------------------------------------------------------------------------------- routing

PROTECT_SOURCES = ("known_tokens", "pem_body", "url_credentials")
PROTECT_KINDS = ("pem",)
# hand-set: how much a wrong decision on this kind costs (credentials and infra are the bulk of the weighted recall)
KIND_WEIGHT = {"password": 1.0, "token": 1.0, "api_key": 1.0, "secret": 1.0, "private_key": 0.9,
               "url_credential": 1.0, "internal_host": 0.9, "internal_ip": 0.9, "email": 0.8, "phone": 0.8,
               "iban": 0.8, "person_name": 0.7, "pii": 0.8, "unknown": 0.8}
# hand-set monotone map engine score -> P(secret); engines put single weak signals (entropy, a bare keyword)
# around 0.6 and agreeing structural evidence at 0.85+
CALIB = ((0.0, 0.02), (0.3, 0.1), (0.5, 0.25), (0.6, 0.35), (0.75, 0.6), (0.85, 0.75), (0.95, 0.9), (1.0, 0.97))
# sources that only re-shape candidates (not independent evidence)
NEUTRAL_SOURCES = ("dedupe", "propagate_values", "mellum_verify", "h01_verify2", "r2h_route")


def calibrate(score: float, table=CALIB) -> float:
    pts = sorted((float(a), float(b)) for a, b in table)
    if score <= pts[0][0]:
        return pts[0][1]
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        if score <= x1:
            return y0 + (y1 - y0) * (score - x0) / max(1e-9, x1 - x0)
    return pts[-1][1]


def evidence_sources(c) -> tuple:
    return tuple(sorted(s for s in c.sources if s and s not in NEUTRAL_SOURCES))


def expected_gain(group, thr: float, weights: dict, calib_table, agree_bonus: float) -> float:
    """Expected points from asking about one value: P(engine default is wrong) x kind weight x repeat bonus."""
    rep = max(group, key=lambda c: c.score)
    p = calibrate(rep.score, calib_table)
    if len(evidence_sources(rep)) >= 2:
        p = min(0.97, p + agree_bonus)
    masked_by_default = rep.score >= thr
    wrong = (1.0 - p) if masked_by_default else p
    w = float(weights.get(rep.kind, weights.get("unknown", 0.8)))
    occ = 1.0 + 0.15 * min(6, len(group) - 1)
    return max(1e-3, wrong) * w * occ


def bucket_of(c) -> str:
    return f"{c.kind}|{'+'.join(evidence_sources(c))}"


@register("r2h_route")
def r2h_route(ctx, cands, params):
    """params: low (0.3), high (0.9), protect_sources, protect_kinds, max_value_len (200),
    batch_size (20), prompt_version ("h01-verify2-v1"), line_width (160), max_items (0 = all),
    secret_score (0.95), safe_score (0.05), trust_safe_max (1.0), trust_secret_min (0.0),
    fallback ("calib" | "prior" | "mask"), calib_min (5), calib_safe (0.85), calib_secret (0.85),
    follow_confident (false), kind_weight ({}), calib ([[score, p], ...]), agree_bonus (0.15),
    kind_bands ({kind: [low, high]}: a per-kind asked band instead of low..high), min_value_len (6; grouped
    fragments of split or encoded values are never asked, their group decides),
    apply_band (true: false ignores band verdicts, for replay ablations; the prompts stay the same),
    rescue_features ([]: a candidate decided "keep" by an engine step that left one of these feature keys,
    e.g. "r2_corr" = a lone hit of a broad generator, is asked too; Mellum is then the missing second vote),
    rescue_low (0.5), rescue_high (1.0), rescue_prior_factor (0.3: P(secret) of a rescue candidate relative to
    its score, lower than an undecided one), apply_rescue (true), rescue_trust_min (0.0: a rescue SECRET is
    applied only to candidates with at least this score). A rescue candidate without a SECRET verdict stays "keep"."""
    client = getattr(ctx, "mellum", None)
    thr = float(ctx.config.get("threshold", 0.5))
    low, high = float(params.get("low", 0.3)), float(params.get("high", 0.9))
    protect_src = set(params.get("protect_sources", PROTECT_SOURCES))
    protect_kind = set(params.get("protect_kinds", PROTECT_KINDS))
    max_len = int(params.get("max_value_len", 200))
    min_len = int(params.get("min_value_len", 6))
    secret_score = float(params.get("secret_score", 0.95))
    safe_score = float(params.get("safe_score", 0.05))
    trust_safe_max = float(params.get("trust_safe_max", 1.0))
    trust_secret_min = float(params.get("trust_secret_min", 0.0))
    fallback = str(params.get("fallback", "calib"))
    weights = dict(KIND_WEIGHT)
    weights.update(params.get("kind_weight") or {})
    calib_table = params.get("calib") or CALIB
    agree_bonus = float(params.get("agree_bonus", 0.15))

    kind_bands = {k: (float(a), float(b)) for k, (a, b) in (params.get("kind_bands") or {}).items()}
    rescue_feats = tuple(params.get("rescue_features") or ())
    r_low, r_high = float(params.get("rescue_low", 0.5)), float(params.get("rescue_high", 1.0))
    confident = set()
    band = defaultdict(list)
    rescue = defaultdict(list)
    for c in cands:
        if c.group or len(c.value) < min_len:      # fragments of split/encoded values: the group decides
            if c.decision != "keep":
                confident.add(c.value) if c.score > high else None
            continue
        if c.decision == "keep":
            if (rescue_feats and any(f in c.features for f in rescue_feats) and r_low <= c.score <= r_high
                    and c.value and "\n" not in c.value and len(c.value) <= max_len):
                rescue[c.value].append(c)
            continue
        lo, hi = kind_bands.get(c.kind, (low, high))
        if c.decision == "mask" or c.score > hi or protect_src & set(c.sources) or c.kind in protect_kind:
            confident.add(c.value)
            continue
        if c.decision or not lo <= c.score <= hi:
            continue
        if not c.value or "\n" in c.value or len(c.value) > max_len:
            continue
        band[c.value].append(c)
    follow = bool(params.get("follow_confident", False))
    n_follow = 0
    for v in [v for v in band if v in confident]:
        group = band.pop(v)
        if follow:
            for c in group:
                c.score = max(c.score, thr)
                c.features["r2h"] = "follow"
            n_follow += 1
    for v in [v for v in rescue if v in confident]:
        rescue.pop(v)
    if not band and not rescue:
        log(f"r2h_route: empty band ({n_follow} values follow a confident copy)")
        return cands

    rfac = float(params.get("rescue_prior_factor", 0.3))
    values = list(band) + [v for v in rescue if v not in band]
    prio = []
    for v in values:
        if v in band:
            prio.append(expected_gain(band[v], thr, weights, calib_table, agree_bonus))
        else:
            rep = max(rescue[v], key=lambda c: c.score)
            p = calibrate(rep.score, calib_table) * rfac
            w = float(weights.get(rep.kind, weights.get("unknown", 0.8)))
            prio.append(max(1e-3, p) * w * (1.0 + 0.15 * min(6, len(rescue[v]) - 1)))
    max_items = int(params.get("max_items", 0))
    if max_items and len(values) > max_items:
        keep = sorted(sorted(range(len(values)), key=lambda i: -prio[i])[:max_items])
        values = [values[i] for i in keep]
        prio = [prio[i] for i in keep]
    width = int(params.get("line_width", 160))
    items = [make_item(ctx, max(band.get(v) or rescue[v], key=lambda c: c.score), width) for v in values]

    verdicts = [None] * len(values)
    if client is not None:
        from gateway.mellum import parse_numbered
        verdicts = client.judge(items, prompt_version=str(params.get("prompt_version", "h01-verify2-v1")),
                                build_prompt=build_prompt, parse=parse_numbered,
                                batch_size=int(params.get("batch_size", 20)), priority=prio)

    # apply verdicts; collect this repo's answers per bucket for the calibrated fallback
    answers = defaultdict(Counter)
    unanswered = []
    n_secret = n_safe = n_rescued = 0
    apply_band = bool(params.get("apply_band", True))
    apply_rescue = bool(params.get("apply_rescue", True))
    r_trust = float(params.get("rescue_trust_min", 0.0))
    for v, verdict in zip(values, verdicts):
        verdict = verdict.strip().upper() if isinstance(verdict, str) else ""
        group = band.get(v, [])
        if verdict not in ("SECRET", "SAFE"):
            if group:
                unanswered.append(v)
            continue
        n_secret += verdict == "SECRET"
        n_safe += verdict == "SAFE"
        for c in rescue.get(v, []):
            c.features["mellum"] = verdict
            if verdict == "SECRET" and apply_rescue and c.score >= r_trust:
                c.decision = ""
                c.score = max(c.score, secret_score)
                c.features["r2h"] = "rescued"
                if "r2h_route" not in c.sources:
                    c.sources.append("r2h_route")
                n_rescued += 1
        if not apply_band:
            continue
        for c in group:
            answers[bucket_of(c)][verdict] += 1
            c.features["mellum"] = verdict
            if "r2h_route" not in c.sources:
                c.sources.append("r2h_route")
            if verdict == "SECRET" and c.score >= trust_secret_min:
                c.score = max(c.score, secret_score)
            elif verdict == "SAFE" and c.score <= trust_safe_max:
                c.score = min(c.score, safe_score)

    n_demote = n_promote = 0
    if client is not None and unanswered and fallback != "prior" and apply_band:
        cmin = int(params.get("calib_min", 5))
        csafe = float(params.get("calib_safe", 0.85))
        csec = float(params.get("calib_secret", 0.85))
        for v in unanswered:
            for c in band[v]:
                if fallback == "mask":
                    c.score = max(c.score, thr)
                    c.features["r2h"] = "fallback_mask"
                    continue
                a = answers.get(bucket_of(c))
                tot = sum(a.values()) if a else 0
                if tot < cmin:
                    continue
                if a["SAFE"] / tot >= csafe and c.score <= trust_safe_max:
                    c.score = min(c.score, thr - 0.05)
                    c.features["r2h"] = "fallback_safe"
                    n_demote += 1
                elif a["SECRET"] / tot >= csec:
                    c.score = max(c.score, thr)
                    c.features["r2h"] = "fallback_secret"
                    n_promote += 1
    left = client.remaining_s() if client is not None else 0.0
    log(f"r2h_route: {sum(len(g) for g in band.values())} band + {sum(len(g) for g in rescue.values())} rescue "
        f"candidates, {len(values)} values asked, {n_secret} SECRET, {n_safe} SAFE, {n_rescued} rescued, "
        f"{len(unanswered)} band values without verdict (fallback {fallback}: "
        f"{n_demote} demoted, {n_promote} promoted), {n_follow} follow a confident copy, "
        f"sim budget left {left:.0f}s")
    return cands
