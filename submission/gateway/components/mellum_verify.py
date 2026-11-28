"""Minimal hybrid step: Mellum2 checks the uncertain band of the candidate list.

  mellum_verify   undecided candidates (decision == "") with low <= score <= high go to ctx.mellum.judge()
                  with the default numbered prompt (gateway.mellum.build_numbered_prompt / parse_numbered).
                  SECRET -> score secret_score (0.95), SAFE -> score safe_score (0.05),
                  None (no verdict: budget, error, unparseable) -> prior score unchanged (the threshold decides,
                  i.e. fail closed for anything the earlier steps already scored above the threshold).

Priority (which candidates get the simulated budget first): closeness to 0.5 times a kind weight,
closeness = 1 - 2 * |score - 0.5| (1.0 at 0.5, 0.0 at 0 or 1).

Without Mellum (ctx.mellum is None, MELLUM_MODE=off) the step changes nothing.
"""
from __future__ import annotations

from gateway.pipeline import log
from gateway.registry import register

KIND_WEIGHT = {
    "password": 1.0, "token": 1.0, "api_key": 1.0, "private_key": 1.0, "pem": 1.0, "url_credential": 1.0,
    "secret": 0.9, "internal_host": 0.8, "internal_ip": 0.8, "email": 0.7, "phone": 0.7, "iban": 0.7,
    "person_name": 0.6, "address": 0.6, "unknown": 0.5,
}


def _snippet(line: str, col: int, width: int) -> str:
    """At most width chars of line around col (the start of the value), so long lines keep the value."""
    if len(line) <= width:
        return line
    lo = max(0, min(col - width // 3, len(line) - width))
    return line[lo:lo + width]


def make_item(ctx, c, line_width: int = 200, context_lines: int = 0) -> dict:
    s, _ = ctx.line_bounds(c.file, c.start)
    item = {"file": c.file, "value": c.value,
            "line": _snippet(ctx.line_text(c.file, c.start), c.start - s, line_width)}
    if context_lines > 0:
        item["context"] = ctx.context_lines(c.file, c.start, context_lines, context_lines)
    return item


@register("mellum_verify")
def mellum_verify(ctx, cands, params):
    """params: low (0.2), high (0.9), secret_score (0.95), safe_score (0.05), batch_size (20),
    prompt_version ("verify-v1"), kind_weight ({kind: weight}, merged over KIND_WEIGHT),
    line_width (200), context_lines (0: no context block in the prompt)."""
    client = getattr(ctx, "mellum", None)
    if client is None:
        return cands
    low, high = float(params.get("low", 0.2)), float(params.get("high", 0.9))
    secret_score = float(params.get("secret_score", 0.95))
    safe_score = float(params.get("safe_score", 0.05))
    weights = dict(KIND_WEIGHT)
    weights.update(params.get("kind_weight") or {})
    line_width = int(params.get("line_width", 200))
    context_lines = int(params.get("context_lines", 0))

    todo = [c for c in cands if not c.decision and low <= c.score <= high]
    if not todo:
        return cands
    items = [make_item(ctx, c, line_width, context_lines) for c in todo]
    prio = [(1.0 - 2.0 * abs(c.score - 0.5)) * float(weights.get(c.kind, weights.get("unknown", 0.5)))
            for c in todo]
    from gateway.mellum import build_numbered_prompt, parse_numbered
    verdicts = client.judge(items, prompt_version=str(params.get("prompt_version", "verify-v1")),
                            build_prompt=build_numbered_prompt, parse=parse_numbered,
                            batch_size=int(params.get("batch_size", 20)), priority=prio)
    n_secret = n_safe = n_none = 0
    for c, v in zip(todo, verdicts):
        v = v.strip().upper() if isinstance(v, str) else ""
        if v == "SECRET":
            c.score = secret_score
            n_secret += 1
        elif v == "SAFE":
            c.score = safe_score
            n_safe += 1
        else:
            n_none += 1
            continue
        c.features["mellum"] = v
        if "mellum_verify" not in c.sources:
            c.sources.append("mellum_verify")
    log(f"mellum_verify: {len(todo)} asked, {n_secret} SECRET, {n_safe} SAFE, {n_none} no verdict "
        f"(sim budget left {client.remaining_s():.0f}s)")
    return cands
