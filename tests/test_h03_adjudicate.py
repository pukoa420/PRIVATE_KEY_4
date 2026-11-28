"""H-03 adjudication of demoted lone-family candidates. No network, fake Mellum client, invented values."""
import unittest

from gateway import registry
from gateway.components import h03_adjudicate as h03
from gateway.mellum import parse_numbered
from gateway.pipeline import Context, select


class FakeClient:
    """Answers judge() from a {value: verdict} table through the real prompt builder and parser."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def judge(self, items, *, prompt_version, build_prompt=None, parse=None, batch_size=20, priority=None):
        self.calls.append((list(items), list(priority or [])))
        prompt = build_prompt(items)
        self.last_prompt = prompt
        answer = "\n".join(f"{n}: {self.table[it['value']]}" for n, it in enumerate(items, 1)
                           if self.table.get(it["value"]))
        return parse(answer, len(items))

    def remaining_s(self):
        return 100.0


TEXT = ("a = 'Qx7vLp2eWa4Zk'\n"
        "b = 'Rt5uNm8cHs3yB'\n"
        "c = 'Pd9wKf6gJt1qZ'\n"
        "d = 'Lm3bVc8xTr6pW'\n"
        "e = 'Qx7vLp2eWa4Zk'\n")


def _cands(ctx):
    a = ctx.candidate("x.py", 5, 18, score=0.9, source="d04_random")      # lone -> demoted
    b = ctx.candidate("x.py", 25, 38, score=0.8, source="d04_random")     # lone -> demoted
    b2 = ctx.candidate("x.py", 45, 58, score=0.75, source="d02_kw")       # lone -> demoted, no verdict
    d = ctx.candidate("x.py", 65, 78, score=0.8, source="d05_decode")     # not noisy -> untouched
    e = ctx.candidate("x.py", 85, 98, score=0.6, source="d11_pw_assign")  # same value as a, lone -> demoted
    return [a, b, b2, d, e]


class H03Test(unittest.TestCase):
    def setUp(self):
        registry.load_components()

    def _run(self, client):
        ctx = Context(None, {"x.py": TEXT}, {"threshold": 0.7}, mellum=client)
        cands = registry.get("r2_corroborate")(ctx, _cands(ctx), {"min_families": 2, "silent": ["d11"]})
        before = [c.decision for c in cands]
        cands = registry.get("h03_adjudicate")(ctx, cands, {})
        return ctx, before, cands

    def test_off_changes_nothing(self):
        ctx, before, cands = self._run(None)
        self.assertEqual(before, ["keep", "keep", "keep", "", "keep"])
        self.assertEqual([c.decision for c in cands], before)
        self.assertEqual([c.value for c in select(cands, 0.7)], ["Lm3bVc8xTr6pW"])

    def test_secret_masks_safe_and_none_keep(self):
        client = FakeClient({"Qx7vLp2eWa4Zk": "SECRET", "Rt5uNm8cHs3yB": "SAFE"})
        ctx, before, cands = self._run(client)
        # one question per distinct value (a and e share it), the verdict applies to every occurrence
        items, prio = client.calls[0]
        self.assertEqual(sorted(it["value"] for it in items), ["Pd9wKf6gJt1qZ", "Qx7vLp2eWa4Zk", "Rt5uNm8cHs3yB"])
        self.assertEqual([c.decision for c in cands], ["mask", "keep", "keep", "", "mask"])
        self.assertIn("N: SECRET", client.last_prompt)
        self.assertIn("   > a = 'Qx7vLp2eWa4Zk'", client.last_prompt)

    def test_encoded_value_looks_disguised(self):
        self.assertTrue(h03.looks_encoded("c2VydmljZS1wYXNzLTIwMjY="))        # base64 of readable text
        self.assertTrue(h03.looks_encoded("6d792d6c6f67696e2d7077"))          # hex of readable text
        self.assertFalse(h03.looks_encoded("9f86d081884c7d659a2feaa0c55ad015"))  # random digest bytes

    def test_parser_contract(self):
        self.assertEqual(parse_numbered("1: SECRET\n2: SAFE", 3), ["SECRET", "SAFE", None])

    def test_is_a_mellum_step_without_step_cap(self):
        # R2-04 caps every non-Mellum step at step_max_s (60 s); h03 reads the client with getattr(ctx, "mellum", None)
        # and must be recognised as a Mellum step, or the cap interrupts it mid-request (found on factory/best)
        from gateway import pipeline
        self.assertTrue(pipeline._uses_mellum("h03_adjudicate"))
        self.assertTrue(pipeline._uses_mellum("mellum_verify"))
        self.assertFalse(pipeline._uses_mellum("d02_kw"))


if __name__ == "__main__":
    unittest.main()
