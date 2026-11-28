"""D-11 password-shape scorer: invented values only (no dev values)."""
import unittest

from gateway.components.d11_password_shape import pw_shape


class PwShape(unittest.TestCase):
    def test_human_passwords_score_high(self):
        for v in ["Sommer2021!", "Hafen1977!", "Regen@2024", "Wolkenbier42!", "Kn0ck0ut", "Unbel13vable",
                  "tiger-lamp-fluss55", "apple.river.stone12", "xkqzvbnm", "hjwpqmn7", "zH4kLm9qPr2x"]:
            self.assertGreaterEqual(pw_shape(v)[0], 0.7, v)

    def test_decoy_shapes_score_low(self):
        for v in ["spring-sale-2024", "ACTIVE", "pending_review", "login.button.submit", "AUTH_DB_PASSWORD",
                  "secret/data/acme/prod", "^4.0.0", "X-Auth-Token", "ledger-api-token", "automatic",
                  "SodiumChloride", "getPassword", "self.password", "${DB_PASS}", "oauth2Client",
                  "t.rejectUnauthorized", "width:30%", "#passwordErr"]:
            self.assertLess(pw_shape(v)[0], 0.5, v)


if __name__ == "__main__":
    unittest.main()
