"""r3_key_induction: a key whose values the engine masks repeatedly gets its other literal values masked."""
import unittest

from gateway import registry
from gateway.components.r3_keys import assignments, literal_ok, norm_key
from gateway.pipeline import Candidate, Context

V1, V2, V3 = "Qv7mLp2Zt9", "Rk4nXc8Wb3", "Hs6yTd1Pf5"


def cand(files, rel, value, decision="mask", score=0.9, features=None, nth=0):
    text = files[rel]
    s = -1
    for _ in range(nth + 1):
        s = text.index(value, s + 1)
    return Candidate(file=rel, start=s, end=s + len(value), value=value, kind="secret", score=score,
                     decision=decision, features=features or {})


def induce(files, cands, params=None):
    registry.load_components()
    ctx = Context(None, files, {"threshold": 0.7})
    return registry.get("r3_key_induction")(ctx, cands, params or {})


class R3KeyInductionTest(unittest.TestCase):
    def new_ones(self, out, n_before):
        return out[n_before:]

    def test_unmasked_value_added(self):
        for rel, tmpl in ((".env", "door_word=%s\n"), ("c.yaml", "door_word: %s\n"), ("p.properties", "door_word = %s\n")):
            text = tmpl % V1 + tmpl % V2 + tmpl % V3
            files = {rel: text}
            cs = [cand(files, rel, V1), cand(files, rel, V2)]
            out = induce(files, cs)
            self.assertEqual(len(out), 3, rel)
            c = out[2]
            self.assertEqual((c.decision, c.value), ("mask", V3))
            self.assertIn("r3_key_induction", c.sources)
            self.assertEqual(text[c.start:c.end], c.value)

    def test_agreement_keep_switched(self):
        files = {".env": f"door_word={V1}\ndoor_word={V2}\ndoor_word={V3}\n"}
        third = cand(files, ".env", V3, decision="keep", features={"r2_corr": 1})
        out = induce(files, [cand(files, ".env", V1), cand(files, ".env", V2), third])
        self.assertEqual(len(out), 3)
        self.assertEqual(third.decision, "mask")
        self.assertIn("r3_key_induction", third.sources)

    def test_explicit_keep_stays(self):
        files = {".env": f"door_word={V1}\ndoor_word={V2}\ndoor_word={V3}\n"}
        third = cand(files, ".env", V3, decision="keep")
        out = induce(files, [cand(files, ".env", V1), cand(files, ".env", V2), third])
        self.assertEqual(len(out), 3)
        self.assertEqual(third.decision, "keep")

    def test_single_masked_learns_nothing(self):
        files = {".env": f"door_word={V1}\ndoor_word={V2}\n"}
        out = induce(files, [cand(files, ".env", V1)])
        self.assertEqual(len(out), 1)

    def test_low_share_learns_nothing(self):
        vals = ["Aa1bcdef", "Bb2cdefg", "Cc3defgh", "Dd4efghi", "Ee5fghij"]
        files = {".env": "".join(f"door_word={v}\n" for v in vals)}
        out = induce(files, [cand(files, ".env", vals[0]), cand(files, ".env", vals[1])])
        self.assertEqual(len(out), 2)
        self.assertEqual(sum(c.decision == "mask" for c in out), 2)

    def test_stop_keys_never_learned(self):
        for key in ("name", "value"):
            files = {".env": f"{key}={V1}\n{key}={V2}\n{key}={V3}\n"}
            out = induce(files, [cand(files, ".env", V1), cand(files, ".env", V2)])
            self.assertEqual(len(out), 2, key)

    def test_literal_ok(self):
        for v in ("${VAR}", "<your-value>", "true", "12345", "abc", "$(cmd)", "{{ tpl }}", "aaaaaaaa", "xxxxxxxx"):
            self.assertFalse(literal_ok(v), v)
        self.assertTrue(literal_ok(V1))

    def test_non_literals_not_added_end_to_end(self):
        files = {".env": f"door_word={V1}\ndoor_word={V2}\ndoor_word=${{VAR}}\ndoor_word=true\n"
                         f"door_word=12345\ndoor_word=abc\ndoor_word=<your-value>\n"}
        out = induce(files, [cand(files, ".env", V1), cand(files, ".env", V2)])
        self.assertEqual(len(out), 2)

    def test_assignments_code_vs_config(self):
        code = 'gate_phrase = "Qv7mLp2Zt9"\nother_key = some_call\n'
        self.assertEqual([k for k, _, _ in assignments("m.py", code)], ["gate_phrase"])
        cfg = "gate_phrase = Qv7mLp2Zt9\nother_key = some_call\n"
        self.assertEqual([k for k, _, _ in assignments("m.properties", cfg)], ["gate_phrase", "other_key"])
        k, s, e = assignments("m.py", code)[0]
        self.assertEqual(code[s:e], "Qv7mLp2Zt9")

    def test_norm_key(self):
        self.assertEqual(norm_key("Door-Word"), "door_word")
        self.assertEqual(norm_key('"Door_Word"'), "door_word")
        self.assertEqual(norm_key("app.auth.Door-Word"), "door_word")
        self.assertEqual(norm_key("cfg/DOOR_WORD"), "door_word")

    def test_key_variants_are_one_key(self):
        files = {".env": f"Door-Word={V1}\ndoor_word={V2}\nDOOR_WORD={V3}\n"}
        out = induce(files, [cand(files, ".env", V1), cand(files, ".env", V2)])
        self.assertEqual(len(out), 3)
        self.assertEqual(out[2].value, V3)

    def test_values_across_files_count_together(self):
        files = {"a.env": f"door_word={V1}\n", "b.env": f"door_word={V2}\n", "c.env": f"door_word={V3}\n"}
        out = induce(files, [cand(files, "a.env", V1), cand(files, "b.env", V2)])
        self.assertEqual(len(out), 3)
        self.assertEqual((out[2].file, out[2].value), ("c.env", V3))

    def test_min_masked_param(self):
        files = {".env": f"door_word={V1}\ndoor_word={V2}\ndoor_word={V3}\n"}
        out = induce(files, [cand(files, ".env", V1), cand(files, ".env", V2)], {"min_masked": 3})
        self.assertEqual(len(out), 2)

    def test_threshold_candidate_counts_as_masked(self):
        files = {".env": f"door_word={V1}\ndoor_word={V2}\ndoor_word={V3}\n"}
        a = cand(files, ".env", V1, decision="", score=0.8)
        b = cand(files, ".env", V2, decision="", score=0.5)   # below threshold: not masked
        out = induce(files, [a, b])
        self.assertEqual(len(out), 2)


if __name__ == "__main__":
    unittest.main()
