"""Offline checks for gateway/components/d03_fp_filters.py (no network, made-up values only)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway import pipeline  # noqa: E402
from gateway.registry import load_components  # noqa: E402

load_components()
from gateway.components import d03_fp_filters as F  # noqa: E402


def reasons(line, value, source="keyword_assign", file="app/settings.yaml"):
    ctx = pipeline.Context(None, {file: line + "\n"}, config={})
    s = line.index(value)
    c = ctx.candidate(file, s, s + len(value), source=source, score=0.8)
    return F.fp_reasons(ctx, c)


class FpFilterTest(unittest.TestCase):
    def test_false_positive_classes(self):
        self.assertIn("template", reasons('password: "${DB_PASSWORD}"', "${DB_PASSWORD}"))
        self.assertIn("type_hint", reasons("def f(password: str):", "str", file="a.yaml"))
        self.assertIn("uuid", reasons("id = 123e4567-e89b-12d3-a456-426614174000",
                                      "123e4567-e89b-12d3-a456-426614174000", source="entropy"))
        self.assertIn("version_date", reasons("token_expiry: 2031-04-05", "2031-04-05"))
        self.assertIn("algorithm", reasons("token_alg: AES-256-GCM", "AES-256-GCM"))
        self.assertIn("key_similar", reasons("password: password_value", "password_value"))
        self.assertIn("key_meta", reasons("secret_name: my-app-tls", "my-app-tls"))
        self.assertIn("identifier", reasons("x = getUserAccountSettings", "getUserAccountSettings", source="entropy"))
        self.assertIn("path", reasons("key_file: /etc/ssl/private/server.key", "/etc/ssl/private/server.key"))
        self.assertIn("seq_repeat", reasons("pin: abcdefgh", "abcdefgh"))
        self.assertIn("dummy", reasons("password: changeme", "changeme"))
        self.assertIn("lockfile", reasons('"integrity": "sha512-Zm9vYmFyYmF6cXV4cXV1eA9hYmNkZWZnaGlqa2xtbm9w"',
                                          "Zm9vYmFyYmF6cXV4cXV1eA9hYmNkZWZnaGlqa2xtbm9w", source="entropy",
                                          file="web/package-lock.json"))

    def test_random_values_pass(self):
        for v in ("q8Zr2LwXv9KpT3mNc7Ye", "Xk29vQpLm3RtZw8yBn4H6sJd", "9f3b2c7e1a4d8b6c0e5f7a9b3c2d1e4f"):
            self.assertEqual(reasons(f"api_key: {v}", v), [], v)
            self.assertEqual(reasons(f"blob = {v}", v, source="entropy"), [], v)
            self.assertEqual(reasons(f"signing_key = {v}", v, source="entropy"), [], v)
        # a key-less hex blob is a hash / id by design (generic_hex)
        self.assertIn("generic_hex", reasons("x-build 9f3b2c7e1a4d8b6c0e5f7a9b3c2d1e4f", "9f3b2c7e1a4d8b6c0e5f7a9b3c2d1e4f",
                                             source="entropy"))

    def test_internal_host_label_guard(self):
        self.assertEqual(reasons('DB_HOST: "orders-cache-02.int.acme-internal.net"', "orders-cache-02",
                                 source="entropy"), [])
        self.assertIn("identifier", reasons("url: https://avatars.githubusercontent.com/u/1", "githubusercontent",
                                            source="entropy"))

    def test_protected_sources_untouched(self):
        ctx = pipeline.Context(None, {"a.env": "TOKEN=changeme\n"}, config={})
        c = ctx.candidate("a.env", 6, 14, source="known_tokens", score=0.9)
        out = F.d03_fp_filters(ctx, [c], {})
        self.assertEqual(out[0].decision, "")


if __name__ == "__main__":
    unittest.main()
