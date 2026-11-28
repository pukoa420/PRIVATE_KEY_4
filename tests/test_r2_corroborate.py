"""R2 corroboration rule. No network, invented values."""
import unittest

from gateway import registry
from gateway.pipeline import Context


class R2CorroborateTest(unittest.TestCase):
    def test_lone_broad_generator_is_kept_back(self):
        registry.load_components()
        text = "a = 'Qx7vLp2eWa4Zk'\nb = 'Rt5uNm8cHs3yB'\nc = 'Pd9wKf6gJt1qZ'\nd = 'Lm3bVc8xTr6pW'\n"
        ctx = Context(None, {"x.py": text}, {"threshold": 0.5})
        lone = ctx.candidate("x.py", 5, 18, score=0.9, source="d04_random")
        pair = ctx.candidate("x.py", 25, 38, score=0.8, source="d04_random")
        pair.sources.append("d02_kw")
        same_idea = ctx.candidate("x.py", 45, 58, score=0.8, source="d02_kw")
        same_idea.sources.append("keyword_assign")          # one family ("kw"), not a second opinion
        other = ctx.candidate("x.py", 65, 78, score=0.8, source="d05_decode")
        out = registry.get("r2_corroborate")(ctx, [lone, pair, same_idea, other], {"min_families": 2})
        self.assertEqual([c.decision for c in out], ["keep", "", "keep", ""])


if __name__ == "__main__":
    unittest.main()
