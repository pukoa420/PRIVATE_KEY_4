"""R2 per-source / per-kind thresholds. No network, invented values."""
import unittest

from gateway import registry
from gateway.pipeline import Context


class R2ThresholdTest(unittest.TestCase):
    def test_source_and_kind_thresholds(self):
        registry.load_components()
        text = "a = 'Qx7vLp2eWa4Zk'\nb = 'Rt5uNm8cHs3yB'\nc = 'Pd9wKf6gJt1qZ'\n"
        ctx = Context(None, {"x.py": text}, {"threshold": 0.5})
        a = ctx.candidate("x.py", 5, 18, kind="password", score=0.65, source="d12_comment_secrets")
        b = ctx.candidate("x.py", 25, 38, kind="token", score=0.65, source="d02_kw")
        b.sources.append("d12_comment_secrets")
        c = ctx.candidate("x.py", 45, 58, kind="password", score=0.7, source="d02_kw")
        out = registry.get("r2_thresholds")(ctx, [a, b, c], {
            "by_source": {"d12_comment_secrets": 0.7}, "by_kind": {"password": 0.75}})
        self.assertEqual(out[0].decision, "keep")     # 0.65 < 0.75 (kind raises the source bar)
        self.assertEqual(out[1].decision, "")         # lowest source bar (default 0.5) applies
        self.assertEqual(out[2].decision, "keep")     # kind bar 0.75


if __name__ == "__main__":
    unittest.main()
