"""D-07 auth sinks: credential-taking call positions, Authorization schemes, CLI flags. No network."""
import unittest

from gateway import registry
from gateway.pipeline import Context


def run(files, params=None):
    registry.load_components()
    ctx = Context(None, files, {})
    return {(c.file, c.value): c for c in registry.get("d07_auth_sinks")(ctx, [], params or {})}


class AuthSinkTest(unittest.TestCase):
    def test_call_positions(self):
        got = run({"a.py": 'con = pymysql.Connect("127.0.0.1", "root", "jfmw", "db")\n'
                           'client.login("bob", "Summer2024!")\n'
                           'ssh.connect("10.0.0.5", 22, "deploy", "s3cretPw!")\n'
                           'login, password = "me@example.org", "ikpowrtzan"\n'
                           'r = requests.get(u, auth=("svc", "Hunter2x9"))\n'})
        for v in ("jfmw", "Summer2024!", "s3cretPw!", "ikpowrtzan", "Hunter2x9"):
            self.assertIn(("a.py", v), got)
        for v in ("root", "bob", "deploy", "127.0.0.1", "me@example.org", "svc"):
            self.assertNotIn(("a.py", v), got)       # users and hosts stay

    def test_placeholders_and_code_are_not_masked(self):
        got = run({"b.py": 'r = client.get("/", auth=("tom", "example"))\n'
                           'psycopg2.connect(host="db.internal", user="kasse", dbname="x")\n'
                           'x.setPassword("some-password")\n'
                           'pub.start_pass = start_pass_main;\n',
                   "c.md": "Basic Authentication is supported.\n"
                           "{'Authorization': 'Basic login_and_password_removed'}\n"
                           "use the --password option to set it\n"})
        self.assertEqual(got, {})

    def test_headers_and_cli(self):
        got = run({"d.http": "Authorization: Basic Qm7TxR2vLp9eWa4ZkN0cHs8yBd3uJf6G\n"
                             "WWW-Authenticate: NTLM KrWPDZMQBHYLTSGVNXwEJCRFKAPMdhTBs83QLNVe\n",
                   "e.sh": "mysql -h db -u app -p'Xy7#kLm2' analytics < x.sql\n"
                           "curl -fsS -u \"deploy:Dep10y#x\" https://h/upload/\n"})
        for k in (("d.http", "Qm7TxR2vLp9eWa4ZkN0cHs8yBd3uJf6G"), ("d.http", "KrWPDZMQBHYLTSGVNXwEJCRFKAPMdhTBs83QLNVe"),
                  ("e.sh", "Xy7#kLm2"), ("e.sh", "Dep10y#x")):
            self.assertIn(k, got)


if __name__ == "__main__":
    unittest.main()
