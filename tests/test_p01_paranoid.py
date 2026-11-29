"""p01 Paranoid-level generators: what the default rules keep on purpose is masked here. Invented values only."""
import json
import unittest
from pathlib import Path

from gateway import pipeline
from gateway.components.p01_paranoid import (is_config_file, p01_cred_any, p01_cred_files, p01_infra_all,
                                             p01_pii_all, paranoid_cred_name, paranoid_value_ok)
from gateway.pipeline import Context

ROOT = Path(__file__).resolve().parents[1]


def masked(fn, files):
    ctx = Context(None, files, budget_s=60)
    return {(c.file, c.value) for c in fn(ctx, [], {}) if c.decision == "mask"}


def values(fn, files):
    return {v for _, v in masked(fn, files)}


class CredAnyTest(unittest.TestCase):
    def test_names(self):
        for n in ("DB_PASSWORD", "stripe_key", "license_key", "admin_pin", "mfa_seed", "smtp.passwd",
                  "PASSWORD_PLAIN"):
            self.assertTrue(paranoid_cred_name(n), n)
        for n in ("primary_key", "cache_key", "password_min_length", "token_url", "is_password_set", "DB_NAME",
                  "sort_key", "password_reset_link"):
            self.assertFalse(paranoid_cred_name(n), n)

    def test_config_files(self):
        for rel in (".env", ".env.production", "config/app.yml", "wp-config.php", "settings.py", "db.properties"):
            self.assertTrue(is_config_file(rel), rel)
        for rel in (".env.example", "config.sample.yml", "app.py", "README.md", "settings.dist.php"):
            self.assertFalse(is_config_file(rel), rel)

    def test_values(self):
        for v in ("admin123", "changeme", "password", "secret", "1234", "ab#9"):
            self.assertTrue(paranoid_value_ok(v, "password", "config.yml", True, True), v)
        for v in ("", "********", "xxxx", "${DB_PASS}", "{{ vault_pw }}", "true", "null", "/run/secrets/db",
                  "<your-password>", "Please enter your password", "8"):
            self.assertFalse(paranoid_value_ok(v, "password", "config.yml", True, True), v)
        # outside real config files only values with a credential shape count
        self.assertFalse(paranoid_value_ok("changeme", "password", "test_login.py", True, False))
        self.assertFalse(paranoid_value_ok("settings.db_password", "password", "app.py", False, False))
        self.assertTrue(paranoid_value_ok("Hunter42x", "password", "test_login.py", True, False))

    def test_weak_and_placeholder_values_are_masked(self):
        files = {
            ".env": "DB_PASSWORD=changeme\nADMIN_PASSWORD=admin123\nAPP_NAME=shop\nREDIS_PASSWORD=${REDIS_PW}\n",
            "config.yml": "smtp:\n  password: password\n  user: mailer\nstripe_key: sk_shop_9\n",
            "wp-config.php": "define('AUTH_SALT', 'salt');\ndefine('DB_NAME', 'shop');\n",
            "app.py": "login(user='kim', password='kim')\npw = settings.password\nfield = {'type': 'password'}\n",
            ".env.example": "DB_PASSWORD=changeme\n",
            "README.md": "Set `password: changeme` in your config.\n",
        }
        got = masked(p01_cred_any, files)
        self.assertEqual(got, {(".env", "changeme"), (".env", "admin123"), ("config.yml", "password"),
                               ("config.yml", "sk_shop_9"), ("wp-config.php", "salt"), ("app.py", "kim")})


class CredFilesTest(unittest.TestCase):
    def test_known_files(self):
        files = {
            "conf/.htpasswd": "ops:abJk29dLx0QmE\nbackup:{SHA}Wm9vYmFyYmF6cXV4cXV1eA==\n",
            "etc/shadow": "root:!:19000:0:99999:7:::\nkim:$y$j9T$abc$Defghijklmnopq:19000:0:99999:7:::\n",
            ".pgpass": "db.vantor.lan:5432:shop:shop_rw:Teich4821\n",
            ".netrc": "machine git.vantor.lan login deploy password Fjord#77\n",
            "keys/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAA\n"
                               "-----END OPENSSH PRIVATE KEY-----\n",
            "certs/site.pem": "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBa\n"
                              "-----END CERTIFICATE-----\n",
            "keys/id_ed25519.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN9 kim@laptop\n",
            "notes.txt": "root:hunter2\n",
        }
        got = values(p01_cred_files, files)
        for want in ("abJk29dLx0QmE", "{SHA}Wm9vYmFyYmF6cXV4cXV1eA==", "$y$j9T$abc$Defghijklmnopq", "Teich4821",
                     "Fjord#77", "deploy", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAA",
                     "MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBa"):
            self.assertIn(want, got)
        self.assertNotIn("!", got)
        self.assertFalse({f for f, _ in masked(p01_cred_files, files)} & {"keys/id_ed25519.pub", "notes.txt"})


class PiiAllTest(unittest.TestCase):
    def test_contact_money_ids_names(self):
        files = {"CONTRIBUTING.md": (
            "Questions: info@vantor-shop.de or kim@example.com\n"
            "Refund to DE44 5001 0517 5407 3249 31 or GB33BUKB20201555555555\n"
            "card 4539 1488 0343 6467, order 1234 5678 9012 3456\n"
            "SSN: 123-45-6789, DOB: 1984-03-12\n"
            "Signed-off-by: Henrietta Vogelsang <h.v@fjordmail.no>\n"
            "@author Oswin Pemberton\n"
            "Copyright (c) 2021 Bartholomew Quist\n"
            "Run Tests <ci@vantor-shop.de>\n")}
        got = values(p01_pii_all, files)
        for want in ("info@vantor-shop.de", "DE44 5001 0517 5407 3249 31", "GB33BUKB20201555555555",
                     "4539 1488 0343 6467", "123-45-6789", "1984-03-12", "Henrietta Vogelsang", "Oswin Pemberton",
                     "Bartholomew Quist"):
            self.assertIn(want, got)
        for keep in ("kim@example.com", "1234 5678 9012 3456", "Run Tests"):
            self.assertNotIn(keep, got)

    def test_ssh_remote_is_not_a_mailbox(self):
        self.assertEqual(masked(p01_pii_all, {"a.cfg": "url = git@github.com:org/repo.git\n"}), set())


class InfraAllTest(unittest.TestCase):
    def test_ips(self):
        files = {"deploy.yml": (
            "gateway: 192.168.1.1\nbridge: 172.17.0.2\nlb: 10.0.0.7\nvpc: 10.20.0.0/16\nall: 10.0.0.0/8\n"
            "net: 10.4.0.0\nedge: 84.17.33.201\nloopback: 127.0.0.1\nresolver: 8.8.8.8\ndocs: 192.0.2.10\n"
            "version: 1.2.3.4\n")}
        got = values(p01_infra_all, files)
        for want in ("192.168.1.1", "172.17.0.2", "10.0.0.7"):
            self.assertIn(want, got)
        for keep in ("10.0.0.0/8", "10.4.0.0", "84.17.33.201", "127.0.0.1", "8.8.8.8", "192.0.2.10", "1.2.3.4"):
            self.assertNotIn(keep, got)

    def test_company_domain_siblings(self):
        files = {"deploy.yml": (
            "db: postgres://db-prod.vantor-shop.de:5432/shop\n"
            "docs: https://docs.vantor-shop.de\nsite: https://www.vantor-shop.de\napex: vantor-shop.de\n"
            "other: https://docs.djangoproject.com\nrepo: https://api.github.com\nsite2: https://example.com\n")}
        got = values(p01_infra_all, files)
        for want in ("db-prod.vantor-shop.de", "docs.vantor-shop.de", "www.vantor-shop.de", "vantor-shop.de"):
            self.assertIn(want, got)
        for keep in ("docs.djangoproject.com", "api.github.com", "example.com"):
            self.assertNotIn(keep, got)
        # without an internal host the same public hosts are left alone
        self.assertEqual(values(p01_infra_all, {"a.md": "see https://docs.vantor-shop.de\n"}), set())

    def test_code_identifiers_are_not_hosts(self):
        files = {"app.py": "import os.path\nx = config.db.host\nurl = 'https://crm-prod.vantor-shop.de'\n"}
        self.assertEqual(values(p01_infra_all, files), {"crm-prod.vantor-shop.de"})


class ConfigTest(unittest.TestCase):
    def test_paranoid_config_loads_and_extends_v2(self):
        cfg = pipeline.load_config(str(ROOT / "configs" / "PARANOID.json"))
        v2 = json.loads((ROOT / "configs" / "R2-BEST-v2.json").read_text())
        steps = [s["use"] for s in cfg["pipeline"]]
        for name in ("g01_crypt_hash", "g01_cred_assign", "g01_key_files", "g01_pii_general", "p01_cred_any",
                     "p01_cred_files", "p01_pii_all", "p01_infra_all"):
            self.assertIn(name, steps)
        self.assertTrue(set(s["use"] for s in v2["pipeline"]) <= set(steps))
        corr = next(s for s in cfg["pipeline"] if s["use"] == "r2_corroborate")
        # lone keyword and password-assignment hits no longer need a second opinion; very sure random tokens neither
        self.assertNotIn("kw", corr["params"]["noisy"])
        self.assertEqual(corr["params"]["families"]["d11_pw_assign"], "d11a")
        self.assertLess(corr["params"]["strong_score"], 1.0)
        self.assertLessEqual(cfg["threshold"], v2["threshold"])

    def test_end_to_end_masks_decoy_classes(self):
        files = {
            ".env": "DB_PASSWORD=changeme\nADMIN_EMAIL=info@vantor-shop.de\nDB_HOST=10.0.0.7\n",
            "db/seed.sql": "INSERT INTO users VALUES ('kim', '$2b$10$" + "Qw3rTy7uIoP9aSdFgHjKlZxCvBnM1qAz2WsX3eDc4RfV5tGb6YhN7"
                           + "');\n",
        }
        cfg = pipeline.load_config(str(ROOT / "configs" / "PARANOID.json"))
        ctx = Context(None, files, cfg, budget_s=120)
        chosen = {c.value for c in pipeline.select(pipeline.run_pipeline(ctx), cfg["threshold"])}
        for want in ("changeme", "info@vantor-shop.de", "10.0.0.7"):
            self.assertIn(want, chosen)
        self.assertTrue(any(v.startswith("$2b$10$") for v in chosen))


if __name__ == "__main__":
    unittest.main()
