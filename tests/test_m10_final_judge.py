"""M-10 final judge: tiers, small context, parsing, verdicts and the no-verdict fallback. Fake client, no
network, invented values."""
import unittest

from gateway.components import m10_final_judge as m10
from gateway.pipeline import Context, select


class FakeClient:
    """Answers judge() from a {value-substring: verdict} table through the real prompt builder and parser."""

    mode = "fake"

    def __init__(self, table, raw=None):
        self.table = table
        self.raw = raw
        self.prompts = []

    def judge(self, items, *, prompt_version, build_prompt=None, parse=None, batch_size=20, priority=None):
        out = []
        for i in range(0, len(items), batch_size):
            batch = items[i:i + batch_size]
            prompt = build_prompt(batch)
            self.prompts.append(prompt)
            if self.raw is not None:
                answer = self.raw
            else:
                lines = []
                for n, it in enumerate(batch, 1):
                    for needle, verdict in self.table.items():
                        if f"⟦{needle}⟧" in it["snippet"]:
                            lines.append(f"SECRET_{n}: {verdict}")
                answer = "\n".join(lines)
            out.extend(parse(answer, len(batch)))
        return out

    def remaining_s(self):
        return 100.0


PAD = "x" * 300
TEXT = (f"# {PAD}\n"
        "api_token = 'Hq7vLp2eWa4ZkT9u'\n"      # selected, score 0.8   -> ask
        "db_pass = 'Rt5uNm8cHs3yB'\n"            # demoted lone hit      -> ask
        "aws = 'AKIAQWERTYUIOPASDFGH'\n"         # vendor token          -> sure
        "name = 'changeme'\n"                    # public keep           -> public
        f"note = 'Pd9wKf6gJt1qZ' {PAD}\n")       # undecided, below thr  -> ask


def _span(text, needle):
    s = text.index(needle)
    return s, s + len(needle)


def _ctx(client=None):
    ctx = Context(None, {"cfg/app.py": TEXT}, config={"threshold": 0.7}, mellum=client)
    mk = lambda needle, **kw: ctx.candidate("cfg/app.py", *_span(TEXT, needle), **kw)  # noqa: E731
    a = mk("Hq7vLp2eWa4ZkT9u", score=0.8, source="d02_kw")
    b = mk("Rt5uNm8cHs3yB", score=0.75, source="d04_random", decision="keep", features={"r2_corr": 1})
    c = mk("AKIAQWERTYUIOPASDFGH", score=0.9, source="d01_vendor_tokens")
    d = mk("changeme", score=0.6, source="d02_kw", decision="keep")
    e = mk("Pd9wKf6gJt1qZ", score=0.5, source="d04_random")
    return ctx, [a, b, c, d, e]


class Tiers(unittest.TestCase):
    def test_tiers(self):
        ctx, cands = _ctx()
        got = [m10.tier(c, 0.7, {}) for c in cands]
        self.assertEqual(got, ["ask", "ask", "sure", "public", "ask"])

    def test_mellum_off_changes_nothing(self):
        ctx, cands = _ctx(None)
        before = [c.value for c in select(cands, 0.7)]
        m10.mellum_final_judge(ctx, cands, {})
        self.assertEqual([c.value for c in select(cands, 0.7)], before)


class Prompt(unittest.TestCase):
    def test_small_context_same_line_only(self):
        ctx, cands = _ctx()
        it = m10.make_item(ctx, cands[4], window=20)
        self.assertIn("⟦Pd9wKf6gJt1qZ⟧", it["snippet"])
        self.assertNotIn("\n", it["snippet"])
        self.assertLess(len(it["snippet"]), 20 + 20 + 13 + 10)
        self.assertNotIn("api_token", it["snippet"])     # neighbouring lines are never shown

    def test_long_value_shortened(self):
        self.assertEqual(m10._shorten("a" * 50 + "b" * 50, 21), "a" * 10 + "…" + "b" * 10)

    def test_prompt_numbers_proposals(self):
        p = m10.build_prompt([{"file": "a.py", "snippet": "x = ⟦v⟧"}, {"file": "b.py", "snippet": "y = ⟦w⟧"}])
        self.assertIn("SECRET_1 (a.py): x = ⟦v⟧\n", p)
        self.assertIn("SECRET_2 (b.py): y = ⟦w⟧\n", p)


class Parse(unittest.TestCase):
    def test_formats(self):
        ans = "SECRET_1: REPLACE\n**SECRET_2**: keep\n3: REPLACE\nSECRET_4 - KEEP, SECRET_5: REPLACE\nSECRET_9: KEEP"
        self.assertEqual(m10.parse_answer(ans, 6), ["REPLACE", "KEEP", "REPLACE", "KEEP", "REPLACE", None])

    def test_empty(self):
        self.assertEqual(m10.parse_answer("", 2), [None, None])
        self.assertEqual(m10.parse_answer(None, 1), [None])


class Verdicts(unittest.TestCase):
    def test_replace_and_keep(self):
        client = FakeClient({"Hq7vLp2eWa4ZkT9u": "KEEP", "Rt5uNm8cHs3yB": "REPLACE", "Pd9wKf6gJt1qZ": "REPLACE"})
        ctx, cands = _ctx(client)
        m10.mellum_final_judge(ctx, cands, {})
        masked = {c.value for c in select(cands, 0.7)}
        self.assertEqual(masked, {"Rt5uNm8cHs3yB", "AKIAQWERTYUIOPASDFGH", "Pd9wKf6gJt1qZ"})
        self.assertFalse(any("AKIA" in p for p in client.prompts))   # sure tier is never asked
        self.assertFalse(any("changeme" in p for p in client.prompts))

    def test_no_verdict_keeps_engine_decision(self):
        client = FakeClient({}, raw="I am not sure.")
        ctx, cands = _ctx(client)
        before = {c.value for c in select(cands, 0.7)}
        m10.mellum_final_judge(ctx, cands, {})
        self.assertEqual({c.value for c in select(cands, 0.7)}, before)

    def test_no_verdict_mask_mode(self):
        client = FakeClient({}, raw="")
        ctx, cands = _ctx(client)
        m10.mellum_final_judge(ctx, cands, {"no_verdict": "mask"})
        self.assertIn("Rt5uNm8cHs3yB", {c.value for c in select(cands, 0.7)})

    def test_unmask_limited_by_score(self):
        client = FakeClient({"Hq7vLp2eWa4ZkT9u": "KEEP"})
        ctx, cands = _ctx(client)
        m10.mellum_final_judge(ctx, cands, {"unmask_max": 0.5})
        self.assertIn("Hq7vLp2eWa4ZkT9u", {c.value for c in select(cands, 0.7)})

    def test_value_with_sure_occurrence_not_asked(self):
        client = FakeClient({})
        ctx, cands = _ctx(client)
        extra = ctx.candidate("cfg/app.py", *_span(TEXT, "Hq7vLp2eWa4ZkT9u"), score=0.99, source="known_tokens")
        m10.mellum_final_judge(ctx, cands + [extra], {})
        self.assertFalse(any("Hq7vLp2eWa4ZkT9u" in p for p in client.prompts))


class SkipNoop(unittest.TestCase):
    """Questions whose answer cannot change the output are not sent."""

    def test_masked_value_at_or_above_unmask_max_not_asked(self):
        client = FakeClient({"Hq7vLp2eWa4ZkT9u": "KEEP", "Rt5uNm8cHs3yB": "REPLACE", "Pd9wKf6gJt1qZ": "REPLACE"})
        ctx, cands = _ctx(client)
        m10.mellum_final_judge(ctx, cands, {"unmask_max": 0.8})      # Hq7v... is masked with score 0.8
        asked = "".join(client.prompts)
        self.assertNotIn("Hq7vLp2eWa4ZkT9u", asked)
        self.assertIn("Rt5uNm8cHs3yB", asked)                          # unmasked: REPLACE can add a mask
        self.assertIn("Pd9wKf6gJt1qZ", asked)
        self.assertEqual({c.value for c in select(cands, 0.7)}, {"Hq7vLp2eWa4ZkT9u", "Rt5uNm8cHs3yB",
                                                               "AKIAQWERTYUIOPASDFGH", "Pd9wKf6gJt1qZ"})

    def test_same_output_as_asking_everything(self):
        table = {"Hq7vLp2eWa4ZkT9u": "KEEP", "Rt5uNm8cHs3yB": "REPLACE", "Pd9wKf6gJt1qZ": "KEEP"}
        ctx1, c1 = _ctx(FakeClient(table))
        m10.mellum_final_judge(ctx1, c1, {"unmask_max": 0.8})
        ctx2, c2 = _ctx(FakeClient(table))
        m10.mellum_final_judge(ctx2, c2, {"unmask_max": 0.8, "no_verdict": "mask"})   # asks everything
        self.assertEqual({c.value for c in select(c1, 0.7)}, {c.value for c in select(c2, 0.7)})

    def test_mask_mode_still_asks_everything(self):
        client = FakeClient({})
        ctx, cands = _ctx(client)
        m10.mellum_final_judge(ctx, cands, {"unmask_max": 0.8, "no_verdict": "mask"})
        self.assertIn("Hq7vLp2eWa4ZkT9u", "".join(client.prompts))

    def test_can_mask_off_skips_unmasked_values(self):
        client = FakeClient({})
        ctx, cands = _ctx(client)
        m10.mellum_final_judge(ctx, cands, {"can_mask": False})
        asked = "".join(client.prompts)
        self.assertIn("Hq7vLp2eWa4ZkT9u", asked)                       # masked, 0.8 < 0.9: KEEP can unmask
        self.assertNotIn("Rt5uNm8cHs3yB", asked)
        self.assertNotIn("Pd9wKf6gJt1qZ", asked)


if __name__ == "__main__":
    unittest.main()
