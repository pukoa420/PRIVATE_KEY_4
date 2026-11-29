"""g01 general-mode generators: one test per gap class, invented values only."""
import unittest

from gateway.components.g01_general import (cred_name, g01_cred_assign, g01_crypt_hash, g01_key_files,
                                            g01_pii_general, value_ok)
from gateway.pipeline import Context


def masked(fn, files):
    ctx = Context(None, files, budget_s=60)
    return {(c.file, c.value) for c in fn(ctx, [], {}) if c.decision == "mask"}


class CryptHashTest(unittest.TestCase):
    def test_formats(self):
        bc = "$2b$12$" + "Qw3rTy7uIoP9aSdFgHjKlZ" + "xCvBnM1qAz2WsX3eDc4RfV5tGb6YhN7"
        files = {
            "etc/shadow": "root:$6$Xy7kQ2pL$Hb3vN9mT1rS5wE8uJ2kL4pQ7zX0cV6bN.aM3sD9fG1hJ5kL8:19000:0:99999:7:::\n",
            "conf/.htpasswd": "ops:$apr1$r4Nd0mSa$Jk2Lm9Nq4Rs7Tv1Wx3Yz5.\n",
            "db/users.sql": f"INSERT INTO users VALUES (1, 'kim', '{bc}');\n",
            "ldap.ldif": "userPassword: {SSHA}Zm9vYmFyYmF6cXV4cXV1eDEyMzQ1Ng==\n",
            "notes.md": "the format is $6$<salt>$<hash> and $1$2 is a regex group\n",
        }
        got = {f for f, _ in masked(g01_crypt_hash, files)}
        self.assertEqual(got, {"etc/shadow", "conf/.htpasswd", "db/users.sql", "ldap.ldif"})


class CredAssignTest(unittest.TestCase):
    def test_names(self):
        for n in ("AUTH_KEY", "SECURE_AUTH_SALT", "DB_PASSWORD", "$db_pass", "spring.datasource.password",
                  "_authToken", "_auth", "redisPassword", "NONCE_KEY"):
            self.assertTrue(cred_name(n), n)
        for n in ("DB_NAME", "password_length", "token_url", "is_password_set", "max_tokens", "api_key_id", "key"):
            self.assertFalse(cred_name(n), n)

    def test_values(self):
        self.assertTrue(value_ok("admin123", "password", "config.yml", True))
        self.assertTrue(value_ok("Rq9 |x=Lm;2 {Tz@p8 <Wv", "secret", "wp-config.php", True))
        for v in ("changeme", "${DB_PASS}", "<your password>", "put your unique phrase here", "DB_PASSWORD",
                  "Please enter your password", "xxxxxxxx"):
            self.assertFalse(value_ok(v, "password", "config.yml", True), v)
        self.assertFalse(value_ok("settings.db_password", "password", "app.py", False))

    def test_files(self):
        files = {
            "wp-config.php": "define( 'AUTH_KEY', 'q8 Z|w1+Nf{v@Lm3 p;R7^tX(9kD' );\ndefine('DB_NAME', 'shop');\n"
                             "define('DB_PASSWORD', 'Shop2024!');\n",
            ".env": "REDIS_PASSWORD=RedisPass1!\nAPP_NAME=demo\n",
            "app.py": "password = os.environ['DB_PASSWORD']\nconn = connect(password='hunter42x')\n",
            "web.config": '<add key="SmtpPassword" value="Mail#2023" />\n',
        }
        vals = {v for _, v in masked(g01_cred_assign, files)}
        self.assertEqual(vals, {"q8 Z|w1+Nf{v@Lm3 p;R7^tX(9kD", "Shop2024!", "RedisPass1!", "hunter42x", "Mail#2023"})


class KeyFilesTest(unittest.TestCase):
    def test_master_key(self):
        files = {"config/master.key": "4f1c9a7e2b8d3f60a5e7c1d9b2f4a8e3\n",
                 "config/app.key": "not a key file, just prose\n",
                 "keys/server.key": "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"}
        self.assertEqual(masked(g01_key_files, files), {("config/master.key", "4f1c9a7e2b8d3f60a5e7c1d9b2f4a8e3")})


class PiiGeneralTest(unittest.TestCase):
    def test_contact_and_names(self):
        files = {"letter.txt": (
            "Dear Ms. Henrietta Vogelsang,\n"
            "Account holder: Bartholomew Quist\n"
            "Phone: +44 20 3946 7812, mobile (415) 867-2391\n"
            "Mail: h.vogelsang@fjordmail.no or support@fjordmail.no or a@example.com\n"
            "Address: 742 Larkspur Avenue, Brookfield, WI 53045\n"
            "Lieferadresse Kastanienweg 17, 80331 München\n"
            "12 Rue des Tilleuls, 69003 Lyon\n"
            "Kind regards,\nOswin Pemberton\n")}
        vals = {v for _, v in masked(g01_pii_general, files)}
        for want in ("Henrietta Vogelsang", "Bartholomew Quist", "+44 20 3946 7812", "(415) 867-2391",
                     "h.vogelsang@fjordmail.no", "742 Larkspur Avenue, Brookfield, WI 53045",
                     "Kastanienweg 17, 80331 München", "12 Rue des Tilleuls, 69003 Lyon", "Oswin Pemberton"):
            self.assertTrue(any(want in v for v in vals), want)
        self.assertNotIn("support@fjordmail.no", vals)
        self.assertNotIn("a@example.com", vals)

    def test_code_noise(self):
        files = {"ci.yml": "- name: Run Tests\n  name: Build Docker Image\nversion: 1.2.3\n",
                 "app.py": "s = String 2\nip address: 10.0.0.1\nHello World!\n"}
        self.assertEqual(masked(g01_pii_general, files), set())


if __name__ == "__main__":
    unittest.main()
