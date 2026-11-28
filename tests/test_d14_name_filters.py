"""d14_name_filters: names and UI labels that were masked are kept; secrets and PII are untouched."""
import unittest

from gateway.components.d14_name_filters import d14_name_filters, is_symbolic, is_ui_text
from gateway.pipeline import Candidate


def cand(v, kind="secret", file="src/app.py"):
    return Candidate(file=file, start=0, end=len(v), value=v, kind=kind, decision="mask")


class NameFilterTest(unittest.TestCase):
    def test_symbolic(self):
        for v in ("RSA-OAEP-2", "BOB_secp160r2_PUB", "TEST_CASE.KEY_A"):
            self.assertTrue(is_symbolic(v), v)
        for v in ("sk_live_Qx7Rm2Lp9Vt4Nc8Hs3Bz", "correct-horse-battery", "Kq7vR2mXp9", "plainword"):
            self.assertFalse(is_symbolic(v), v)

    def test_ui_text(self):
        self.assertTrue(is_ui_text("Contraseña", "app/locales/es.yml"))
        self.assertTrue(is_ui_text("Mot de passe", "i18n/fr.json"))
        self.assertFalse(is_ui_text("Contraseña", "config/settings.yml"))
        self.assertFalse(is_ui_text("pa55word!", "locales/en.yml"))

    def test_step(self):
        cs = [cand("RSA-OAEP-2"), cand("Contraseña", file="locales/es.po"), cand("sk_live_Qx7Rm2Lp9Vt4Nc8Hs3Bz"),
              cand("JOHN_DOE.EXAMPLE", kind="person_name")]
        d14_name_filters(None, cs, {})
        self.assertEqual([c.decision for c in cs], ["keep", "keep", "mask", "mask"])


if __name__ == "__main__":
    unittest.main()
