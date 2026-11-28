"""D-01 token formats: offline unit checks with synthetic (made-up) values only."""
import base64
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway import registry  # noqa: E402
from gateway.pipeline import Context  # noqa: E402
from gateway.components import d01_tokens as d  # noqa: E402

registry.load_components()


def run(name, text, rel="f.txt", **params):
    ctx = Context(None, {rel: text}, {})
    return [c.value for c in registry.get(name)(ctx, [], params)]


def gh_token(body30: str) -> str:
    return "ghp_" + body30 + d._b62(zlib.crc32(body30.encode()) & 0xFFFFFFFF)


class VendorTest(unittest.TestCase):
    def test_github_crc(self):
        tok = gh_token("Qx7Lm2Pz9Rt4Vw8Ky3Hn6Bj1Cd5Fg0")
        self.assertTrue(d.github_crc_ok(tok))
        self.assertFalse(d.github_crc_ok(tok[:-1] + ("A" if tok[-1] != "A" else "B")))
        self.assertIn(tok, run("d01_vendor_tokens", f'token = "{tok}"'))

    def test_formats(self):
        cases = [
            "xoxb-1234567890-0987654321-Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1",
            "sk_live_" + "Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1",
            "npm_" + "Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1Cd5Fg0SaQx7L",
            "AKIA" + "Q7ZL2PZ9RT4VW8KY",
            "glpat-" + "Zq8Lm2Pz9Rt4Vw8Ky3Hn",
            "SG." + "Zq8Lm2Pz9Rt4Vw8Ky3Hn6B" + "." + "Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1Cd5Fg0SaQx7Lm2Pz9Rt",
        ]
        for tok in cases:
            self.assertIn(tok, run("d01_vendor_tokens", f'x = "{tok}"\n'), tok)

    def test_doc_examples_skipped(self):
        self.assertEqual(run("d01_vendor_tokens", 'k = "AKIAIOSFODNN7EXAMPLE"'), [])

    def test_slack_webhook_path(self):
        vals = run("d01_vendor_tokens", "url: https://hooks.slack.com/services/T0ABCDEF1/B0ABCDEF12/Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1\n")
        self.assertEqual(vals, ["T0ABCDEF1/B0ABCDEF12/Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1"])


class ShapeTest(unittest.TestCase):
    def test_paseto_camouflaged_prefix(self):
        tok = "q7.wobble-xy.Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1Cd5Fg0SaQx7L"
        self.assertIn(tok, run("d01_shapes", f'"build_id": "{tok}"'))

    def test_paserk_public_ids_skipped(self):
        self.assertEqual(run("d01_shapes", '"paserk": "k4.pid.Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1Cd5Fg0SaQx7L"'), [])

    def test_prefix_random_rewritten_prefix(self):
        tok = "wf_deed_9kQmXr2LpVt7NcHs4BzWa1Ye"
        self.assertIn(tok, run("d01_shapes", f'key = "{tok}"'))

    def test_camelcase_identifier_not_random(self):
        self.assertEqual(run("d01_shapes", "x = some_ThisIsAVeryLongCamelCaseName"), [])

    def test_jwt_header_only_skipped(self):
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        self.assertEqual(run("d01_shapes", f'TEST_HEADER = "{hdr}"'), [])


class AuthTest(unittest.TestCase):
    def test_headers(self):
        text = ("Authorization: Basic Zq8Lm2Pz9Rt4Vw8Ky3Hn==\n"
                "WWW-Authenticate: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==\n"
                'req.Header.Set("Proxy-Authorization", "Bearer Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1")\n'
                "Authorization: Digest username=\"bob\", realm=\"x\"\n")
        vals = run("d01_auth_headers", text)
        self.assertIn("Zq8Lm2Pz9Rt4Vw8Ky3Hn==", vals)
        self.assertIn("Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1", vals)
        self.assertTrue(any(v.startswith("TlRMTVNT") for v in vals))
        self.assertFalse(any("username" in v for v in vals))

    def test_no_cross_line(self):
        self.assertEqual(run("d01_auth_headers", "Authorization: Token\nPublicKey=SOMETHING_Long_value\n"), [])


class B64Test(unittest.TestCase):
    def test_random_bytes_key(self):
        v = base64.b64encode(bytes(range(7, 39))).decode()
        self.assertIn(v, run("d01_b64_keys", f'trace_seed: "{v}"'))

    def test_text_not_key(self):
        v = base64.b64encode(b"order:99876:offset:367").decode()
        self.assertEqual(run("d01_b64_keys", f'NEXT = "{v}"'), [])

    def test_encoded_vendor_token(self):
        v = base64.b64encode(b"sk_live_Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1").decode()
        self.assertIn(v, run("d01_b64_keys", f"STRIPE_KEY: {v}\n"))

    def test_xml_attribute_names(self):
        self.assertEqual(run("d01_b64_keys", '<a sendsActionOnEndEditing="YES" x="1">', rel="a.xib"), [])


class PemTest(unittest.TestCase):
    def test_escaped_pem_in_json(self):
        body = "MC4CAQAwBQYDK2VwBCIEIFq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1Cd5Fg0SaQx7Lm2Pz9R"
        text = '{"k": "-----BEGIN PRIVATE KEY-----\\n' + body + '\\n-----END PRIVATE KEY-----\\n"}'
        self.assertEqual(run("d01_pem_extra", text, rel="k.json"), [body])


class PublicTest(unittest.TestCase):
    def test_keep_publishable_and_doc_values(self):
        text = 'a = "pk_live_Zq8Lm2Pz9Rt4Vw8Ky3Hn6Bj1"\nb = "AKIAIOSFODNN7EXAMPLE"\n'
        ctx = Context(None, {"f.py": text}, {})
        cands = [ctx.candidate("f.py", 5, 5 + 32, score=0.9), ctx.candidate("f.py", 44, 64, score=0.9)]
        registry.get("d01_public_values")(ctx, cands, {})
        self.assertEqual([c.decision for c in cands], ["keep", "keep"])


if __name__ == "__main__":
    unittest.main()
