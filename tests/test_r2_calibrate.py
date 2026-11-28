"""R2-02 calibration step. No network, invented values."""
import unittest

from gateway import registry
from gateway.components.r2_calibrate import calibrate_value
from gateway.pipeline import Context

LOW = [[0.7, 0.6], [0.8, 0.65], [0.85, 0.85]]
PARAMS = {"map": {"kw:secret": LOW, "d08_config_parse:secret": LOW, "d11/gibberish": [[0.4, 0.8], [0.7, 0.9]]},
          "by_kind": {"private_key": 0.9}, "revisit_corr": 0.8}


class R2CalibrateTest(unittest.TestCase):
    def test_tables(self):
        self.assertAlmostEqual(calibrate_value(0.8, ["d02_kw"], "secret", PARAMS), 0.65)
        self.assertAlmostEqual(calibrate_value(0.8, ["d02_kw"], "password", PARAMS), 0.8)       # no table: identity
        self.assertAlmostEqual(calibrate_value(0.8, ["d02_kw", "d04_random"], "secret", PARAMS), 0.8)  # max
        self.assertAlmostEqual(calibrate_value(0.72, ["d11_pw_assign"], "secret", PARAMS, {"pw_shape": "gibberish"}),
                               0.9)
        self.assertEqual(calibrate_value(0.95, ["d02_kw"], "token", PARAMS, explicit_only=True), -1.0)

    def test_decisions(self):
        registry.load_components()
        text = "a = 'Qx7vLp2eWa4Zk'\nb = 'Rt5uNm8cHs3yB'\nc = 'Pd9wKf6gJt1qZ'\nd = 'Lm3bVc8xTr6pW'\n"
        ctx = Context(None, {"x.py": text}, {"threshold": 0.7})
        low = ctx.candidate("x.py", 5, 18, kind="secret", score=0.8, source="d02_kw")
        low.sources.append("d08_config_parse")
        pk = ctx.candidate("x.py", 25, 38, kind="private_key", score=0.85, source="d04_random")
        lone = ctx.candidate("x.py", 45, 58, kind="secret", score=0.72, source="d02_kw", decision="keep",
                             features={"r2_corr": 1, "pw_shape": "gibberish"})
        lone.sources.append("d11_pw_assign")
        lone_kw = ctx.candidate("x.py", 65, 78, kind="token", score=0.95, source="d02_kw", decision="keep",
                                features={"r2_corr": 1})
        out = registry.get("r2_calibrate")(ctx, [low, pk, lone, lone_kw], PARAMS)
        self.assertEqual([c.decision for c in out], ["keep", "keep", "mask", "keep"])


if __name__ == "__main__":
    unittest.main()
