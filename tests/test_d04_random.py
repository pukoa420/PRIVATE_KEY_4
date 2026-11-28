"""D-04 d04_random: structural allowlist and randomness scores (no network, synthetic values only)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway import registry  # noqa: E402
from gateway.components import d04_random as d  # noqa: E402
from gateway.pipeline import Context  # noqa: E402


def run(text, rel="app/config.txt", **params):
    registry.load_components()
    ctx = Context("x", {rel: text}, config={})
    params.setdefault("emit_min", 0.0)
    return {c.value: c.score for c in registry.get("d04_random")(ctx, [], params)}


class D04Random(unittest.TestCase):
    def test_random_tokens_score_high(self):
        out = run('vendor_blob = "q8Zr2LwX9vNcT4pKe7YbHs1JmDa6UfGo"\nsesame = 7f3a9c21d84be65f0a1c3e9d72b4f816\n')
        self.assertGreaterEqual(out.get("q8Zr2LwX9vNcT4pKe7YbHs1JmDa6UfGo", 0), 0.5)
        self.assertGreaterEqual(out.get("7f3a9c21d84be65f0a1c3e9d72b4f816", 0), 0.5)

    def test_structural_allowlist(self):
        text = "\n".join([
            'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"',
            "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
            "id: 123e4567-e89b-12d3-a456-426614174000",
            'img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4"',
            "color: #a1b2c3;",
            "version = 1.20.300-beta4",
            "EVP_PKEY_asn1_copy(dst, src);",
            "IV = 0a1b2c3d4e5f60718293a4b5c6d7e8f9",
            "hash = $2b$12$abcdefghijABCDEFGHIJ0.123456789abcdefghijABCDEFGHIJKLMN",
            'encoded: "bm8tY2FjaGUsbm8tc3RvcmU="',
        ])
        out = run(text)
        self.assertEqual({k: v for k, v in out.items() if v >= 0.5}, {})

    def test_lockfile_skipped(self):
        self.assertEqual(run("resolved sha512-q8Zr2LwX9vNcT4pKe7YbHs1JmDa6UfGo\n", rel="package-lock.json"), {})

    def test_words_are_not_random(self):
        self.assertLess(d.rand_score("DescribeInferenceJobRequest"), 0.5)
        self.assertGreater(d.word_coverage("getUserAccountSettings"), 0.5)

    def test_encoded_secret_kept(self):
        # base64 of a random-looking token stays a candidate
        out = run('legacy = "c2tfbGl2ZV9ScTdUYlgybVdrUDlkTHM0VnpOYzhIeUU="\n')
        self.assertTrue(any(v >= 0.5 for v in out.values()))


if __name__ == "__main__":
    unittest.main()
