"""M-10 final judge: tiers, small context, parsing, verdicts and the no-verdict fallback. Fake client, no
network, invented values."""
import unittest

from gateway.components import m10_final_judge as m10
from gateway.pipeline import Candidate, Context, select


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


VTEXT = ("# header\n"
         "page_cursor = 'Vk3mQz8rTn5wYb2e'\n"
         "login_word = 'Jw6dHx9cLp4sUa7g'\n"
         "note_line = 'Zc2fNy5kRv8tMe1q'\n")


def _vc(value, sources, kind, score=0.8, decision="", features=None):
    s = VTEXT.index(value)
    return Candidate("cfg/v.py", s, s + len(value), value=value, kind=kind, score=score,
                     sources=list(sources), features=dict(features or {}), decision=decision)


def _vctx(client):
    return Context(None, {"cfg/v.py": VTEXT}, config={"threshold": 0.7}, mellum=client)


class VerdictPolicyTest(unittest.TestCase):
    def test_password_type(self):
        cases = [(["d11_pw_assign"], "password", True),
                 (["d02_kw", "d11_pw_assign"], "secret", True),
                 (["d11_pw_assign"], "token", False),
                 (["d02_kw"], "password", True),
                 (["d04_random"], "secret", False),
                 (["d11_pw_trigger"], "password", False),
                 (["d04_random", "d11_pw_trigger"], "password", False),
                 (["d02_kw"], "secret", False),
                 (["d11_pw_trigger", "d13_value_consistency"], "password", False),
                 (["d02_kw", "mellum_final_judge"], "password", True)]
        for sources, kind, want in cases:
            with self.subTest(sources=sources, kind=kind):
                c = Candidate("f", 0, 1, value="x", kind=kind, sources=sources)
                self.assertIs(m10.password_type(c), want)

    def test_may_add(self):
        pw = Candidate("f", 0, 1, value="x", kind="password", sources=["d11_pw_assign"])
        rnd = Candidate("f", 0, 1, value="x", kind="secret", sources=["d04_random"])
        for c in (pw, rnd):
            self.assertTrue(m10.may_add(c, {}))
            self.assertFalse(m10.may_add(c, {"can_mask": False}))
        self.assertTrue(m10.may_add(pw, {"add_scope": "password"}))
        self.assertFalse(m10.may_add(rnd, {"add_scope": "password"}))

    def test_may_unmask(self):
        mk = lambda score, sources: Candidate("f", 0, 1, value="x", score=score, sources=sources)  # noqa: E731
        p = {"unmask_max": 0.8}
        self.assertTrue(m10.may_unmask(mk(0.75, ["d02_kw"]), p))
        self.assertFalse(m10.may_unmask(mk(0.85, ["d02_kw"]), p))
        lone = {"unmask_max": 0.8, "unmask_lone": True}
        self.assertTrue(m10.may_unmask(mk(0.9, ["d12_comment_secrets"]), lone))
        self.assertFalse(m10.may_unmask(mk(0.9, ["d02_kw", "d08_config_parse"]), lone))
        self.assertFalse(m10.may_unmask(mk(0.9, ["d05_decode"]), lone))
        self.assertFalse(m10.may_unmask(mk(0.9, ["d13_pw_pairs"]), lone))
        self.assertFalse(m10.may_unmask(mk(0.9, ["d07_auth_sinks"]), lone))
        self.assertFalse(m10.may_unmask(mk(0.5, ["d02_kw"]), {"can_unmask": False}))
        self.assertFalse(m10.may_unmask(mk(0.9, ["d12_comment_secrets"]), {**lone, "can_unmask": False}))

    def _add_setup(self, params):
        client = FakeClient({"Vk3mQz8rTn5wYb2e": "REPLACE", "Jw6dHx9cLp4sUa7g": "REPLACE"})
        ctx = _vctx(client)
        rnd = _vc("Vk3mQz8rTn5wYb2e", ["d04_random"], "secret", decision="keep", features={"r2_corr": 1})
        pw = _vc("Jw6dHx9cLp4sUa7g", ["d11_pw_assign"], "password", decision="keep", features={"r2_corr": 1})
        m10.mellum_final_judge(ctx, [rnd, pw], params)
        return client, rnd, pw

    def test_add_scope_password(self):
        client, rnd, pw = self._add_setup({"add_scope": "password"})
        self.assertEqual(pw.decision, "mask")
        self.assertEqual(rnd.decision, "keep")
        asked = "".join(client.prompts)
        self.assertIn("Jw6dHx9cLp4sUa7g", asked)
        self.assertNotIn("Vk3mQz8rTn5wYb2e", asked)
        self.assertIn("SECRET_1 ", asked)
        self.assertNotIn("SECRET_2 (", asked)

    def test_add_scope_all(self):
        client, rnd, pw = self._add_setup({})
        self.assertEqual(rnd.decision, "mask")
        self.assertEqual(pw.decision, "mask")

    def _lone(self, sources, params):
        client = FakeClient({"Zc2fNy5kRv8tMe1q": "KEEP"})
        ctx = _vctx(client)
        c = _vc("Zc2fNy5kRv8tMe1q", sources, "password", score=0.9, decision="mask")
        m10.mellum_final_judge(ctx, [c], params)
        return client, c

    def test_unmask_lone(self):
        params = {"unmask_max": 0.8, "unmask_lone": True, "sure_score": 0.95}
        client, c = self._lone(["d12_comment_secrets"], params)
        self.assertEqual(c.decision, "keep")
        self.assertIn("Zc2fNy5kRv8tMe1q", "".join(client.prompts))

    def test_unmask_lone_multiple_detectors_not_asked(self):
        params = {"unmask_max": 0.8, "unmask_lone": True, "sure_score": 0.95}
        client, c = self._lone(["d02_kw", "d08_config_parse", "d11_pw_assign"], params)
        self.assertEqual(c.decision, "mask")
        self.assertEqual(client.prompts, [])

    def test_unmask_lone_off(self):
        client, c = self._lone(["d12_comment_secrets"], {"unmask_max": 0.8, "sure_score": 0.95})
        self.assertEqual(c.decision, "mask")
        self.assertEqual(client.prompts, [])


if __name__ == "__main__":
    unittest.main()
