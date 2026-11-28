"""Offline tests for the R2-H router (fake Mellum client, made-up values)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gateway import pipeline  # noqa: E402
from gateway.components import r2h_router as R  # noqa: E402


class FakeClient:
    """Answers by a rule on the value; `answer_n` limits how many items get a verdict (budget)."""

    def __init__(self, rule, answer_n=None):
        self.rule = rule
        self.answer_n = answer_n
        self.asked = []
        self.prio = None

    def judge(self, items, *, prompt_version, build_prompt=None, parse=None, batch_size=20, priority=None):
        self.asked = list(items)
        self.prio = list(priority or [])
        build_prompt(items[:3])          # must not crash
        order = sorted(range(len(items)), key=lambda i: -self.prio[i]) if self.prio else list(range(len(items)))
        allowed = set(order[:self.answer_n]) if self.answer_n is not None else set(order)
        return [self.rule(it["value"]) if i in allowed else None for i, it in enumerate(items)]

    def remaining_s(self):
        return 100.0


def make_ctx(files, client=None):
    ctx = pipeline.Context(Path("/nonexistent"), files, config={"threshold": 0.5, "pipeline": []})
    ctx.mellum = client
    return ctx


def cand(ctx, rel, value, score, kind="secret", source="entropy", nth=0):
    text = ctx.files[rel]
    s = -1
    for _ in range(nth + 1):
        s = text.find(value, s + 1)
    return ctx.candidate(rel, s, s + len(value), kind=kind, score=score, source=source)


TEXT = ("a = 'Qz7wPm2kLx9vRt4n'\n"          # secret-ish
        "b = 'Qz7wPm2kLx9vRt4n'\n"          # same value again
        "commit = 'deadbeefcafe0123456789ab'\n"
        "tok = 'AKIAEXAMPLEEXAMPLE12'\n"
        "pw = 'hunter-two-zebra'\n")


class RouterTests(unittest.TestCase):
    def test_band_dedupe_and_apply(self):
        cl = FakeClient(lambda v: "SAFE" if v.startswith("dead") else "SECRET")
        ctx = make_ctx({"x.py": TEXT}, cl)
        cs = [cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.6), cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.6, nth=1),
              cand(ctx, "x.py", "deadbeefcafe0123456789ab", 0.6),
              cand(ctx, "x.py", "AKIAEXAMPLEEXAMPLE12", 0.9, kind="api_key", source="known_tokens"),
              cand(ctx, "x.py", "hunter-two-zebra", 0.95, kind="password", source="keyword_assign")]
        R.r2h_route(ctx, cs, {})
        asked = sorted(it["value"] for it in cl.asked)
        self.assertEqual(asked, ["Qz7wPm2kLx9vRt4n", "deadbeefcafe0123456789ab"])   # once per value, no strong
        self.assertEqual([c.score for c in cs[:2]], [0.95, 0.95])
        self.assertEqual(cs[2].score, 0.05)
        self.assertEqual(cs[3].score, 0.9)
        self.assertEqual(cs[4].score, 0.95)

    def test_no_client_changes_nothing(self):
        ctx = make_ctx({"x.py": TEXT}, None)
        cs = [cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.6), cand(ctx, "x.py", "deadbeefcafe0123456789ab", 0.4)]
        R.r2h_route(ctx, cs, {})
        self.assertEqual([c.score for c in cs], [0.6, 0.4])

    def test_unanswered_prior_fails_closed(self):
        cl = FakeClient(lambda v: "SAFE", answer_n=0)
        ctx = make_ctx({"x.py": TEXT}, cl)
        cs = [cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.6)]
        R.r2h_route(ctx, cs, {"fallback": "calib"})
        self.assertEqual(cs[0].score, 0.6)        # no answers in the bucket: prior stays (masked)

    def test_calibrated_fallback(self):
        lines = "".join(f"v{i} = 'Rk{i:02d}abcdefghijkLMNOP'\n" for i in range(12))
        cl = FakeClient(lambda v: "SAFE", answer_n=8)
        ctx = make_ctx({"y.py": lines}, cl)
        cs = [cand(ctx, "y.py", f"Rk{i:02d}abcdefghijkLMNOP", 0.6) for i in range(12)]
        R.r2h_route(ctx, cs, {"fallback": "calib", "calib_min": 5, "calib_safe": 0.85})
        self.assertTrue(all(c.score < 0.5 for c in cs))
        cs2 = [cand(ctx, "y.py", f"Rk{i:02d}abcdefghijkLMNOP", 0.6) for i in range(12)]
        R.r2h_route(ctx, cs2, {"fallback": "prior"})
        self.assertEqual(sum(c.score >= 0.5 for c in cs2), 4)

    def test_fallback_mask(self):
        cl = FakeClient(lambda v: "SAFE", answer_n=0)
        ctx = make_ctx({"x.py": TEXT}, cl)
        cs = [cand(ctx, "x.py", "deadbeefcafe0123456789ab", 0.4)]
        R.r2h_route(ctx, cs, {"fallback": "mask"})
        self.assertGreaterEqual(cs[0].score, 0.5)

    def test_trust_band_and_confident_copy(self):
        cl = FakeClient(lambda v: "SAFE")
        ctx = make_ctx({"x.py": TEXT}, cl)
        cs = [cand(ctx, "x.py", "hunter-two-zebra", 0.85, kind="password", source="keyword_assign"),
              cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.6),
              cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.95, nth=1, source="keyword_assign")]
        R.r2h_route(ctx, cs, {"trust_safe_max": 0.8})
        self.assertEqual(cs[0].score, 0.85)        # SAFE not trusted above 0.8
        self.assertEqual([it["value"] for it in cl.asked], ["hunter-two-zebra"])   # confident copy not asked
        self.assertEqual(cs[1].score, 0.6)

    def test_priority_prefers_likely_wrong_defaults(self):
        cl = FakeClient(lambda v: "SAFE")
        ctx = make_ctx({"x.py": TEXT}, cl)
        cs = [cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.6),
              cand(ctx, "x.py", "hunter-two-zebra", 0.88, kind="password", source="d08_config_parse")]
        cs[1].sources.append("keyword_assign")
        R.r2h_route(ctx, cs, {})
        pr = dict(zip([it["value"] for it in cl.asked], cl.prio))
        self.assertGreater(pr["Qz7wPm2kLx9vRt4n"], pr["hunter-two-zebra"])

    def test_rescue_lone_hits(self):
        cl = FakeClient(lambda v: "SECRET" if v.startswith("Qz") else "SAFE")
        ctx = make_ctx({"x.py": TEXT}, cl)
        cs = [cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.9), cand(ctx, "x.py", "deadbeefcafe0123456789ab", 0.9),
              cand(ctx, "x.py", "hunter-two-zebra", 0.3)]
        for c in cs:
            c.decision = "keep"
            c.features["r2_corr"] = 1
        cs[2].features.pop("r2_corr")
        R.r2h_route(ctx, cs, {"rescue_features": ["r2_corr"]})
        self.assertEqual(sorted(it["value"] for it in cl.asked), ["Qz7wPm2kLx9vRt4n", "deadbeefcafe0123456789ab"])
        self.assertEqual((cs[0].decision, cs[0].score), ("", 0.95))
        self.assertEqual(cs[1].decision, "keep")
        self.assertEqual(cs[2].decision, "keep")
        cs2 = [cand(ctx, "x.py", "Qz7wPm2kLx9vRt4n", 0.9)]
        cs2[0].decision = "keep"
        cs2[0].features["r2_corr"] = 1
        R.r2h_route(ctx, cs2, {"rescue_features": ["r2_corr"], "apply_rescue": False})
        self.assertEqual(cs2[0].decision, "keep")


if __name__ == "__main__":
    unittest.main()
