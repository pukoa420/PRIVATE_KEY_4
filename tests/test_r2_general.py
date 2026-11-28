"""R2-03 generic class generators. No network; every value is invented for this test."""
import unittest

from gateway import registry
from gateway.pipeline import Context


def run(step, files, params=None):
    registry.load_components()
    ctx = Context(None, files, {"threshold": 0.7})
    out = registry.get(step)(ctx, [], params or {})
    return sorted({(c.file, c.value) for c in out})


class LexiconTest(unittest.TestCase):
    def test_foreign_keys(self):
        files = {"a.ini": "[db]\nwachtwoord = Qz7!lumen_Fv2\nnaam = vogel\n",
                 "b.env": "CONTRASENA_DB=Rk4~tarn.Ws9\nHOSTNAME=web01\n"}
        vals = [v for _, v in run("r2g_lexicon", files)]
        self.assertIn("Qz7!lumen_Fv2", vals)
        self.assertIn("Rk4~tarn.Ws9", vals)
        self.assertNotIn("vogel", vals)

    def test_prose(self):
        files = {"README.md": "Das Kennwort für den Dienst `svc_x` lautet `Teich#4821Ab`; bitte nicht teilen.\n"
                              "Zugang: Benutzer ops / Wq8pZt3LmN0x.\n"}
        vals = [v for _, v in run("r2g_lexicon", files)]
        self.assertIn("Teich#4821Ab", vals)
        self.assertIn("Wq8pZt3LmN0x", vals)
        self.assertNotIn("svc_x", vals)


class LexiconVariantsTest(unittest.TestCase):
    def test_other_languages(self):
        files = {"a.yaml": "db:\n  mot_de_passe: \"Vx4!sable9Qm\"\n",
                 "b.md": "Le mot de passe du compte `ops` est `Lp2#ruche7Wd`.\n",
                 "c.cfg": "hasło = Mk8?brzoza3Tz\n"}
        vals = [v for _, v in run("r2g_lexicon", files)]
        for v in ("Vx4!sable9Qm", "Lp2#ruche7Wd", "Mk8?brzoza3Tz"):
            self.assertIn(v, vals)


class MultilineTest(unittest.TestCase):
    def test_shapes(self):
        files = {
            "a.properties": "svc.api.token=Ab3dE\\\n    f9GhJk2LmNp4\nname=x\n",
            "b.sh": 'export SIGNING_SECRET="9f8e7d6c5b4a\\\n3f2e1d0c9b8a7f6e"\n',
            "c.yaml": "app:\n  client_secret: |\n    Zx9Qw8Er7Ty6Ui5Op4As3Df2\n  name: demo\n",
            "d.toml": 'service_token = """\nMn4Bv7Cx1Zl0Kj9Hg8Fd2Sa"""\n',
            "e.py": 'API_TOKEN = (\n    "Pq8Rs7Tu6"\n    "Vw5Xy4Za3Bc2"\n)\n',
            "f.yaml": "notes: |\n  plain text block\n",
        }
        files["g.yaml"] = "svc:\n  api_token: >-\n    Tg5Hy6Ju7Ki8Lo9Pa0Sd\n"
        got = run("r2g_multiline", files)
        vals = [v for _, v in got]
        for v in ("Ab3dE", "f9GhJk2LmNp4", "9f8e7d6c5b4a", "3f2e1d0c9b8a7f6e", "Zx9Qw8Er7Ty6Ui5Op4As3Df2",
                  "Mn4Bv7Cx1Zl0Kj9Hg8Fd2Sa", "Pq8Rs7Tu6", "Vw5Xy4Za3Bc2", "Tg5Hy6Ju7Ki8Lo9Pa0Sd"):
            self.assertIn(v, vals)
        self.assertFalse(any(f == "f.yaml" for f, _ in got))


class EnvDefaultTest(unittest.TestCase):
    def test_defaults(self):
        files = {"c.yaml": 'db:\n  password: "${APP_DB_PASSWORD:-Lr5#quill9Tx}"\n  port: "${PORT:-5432}"\n',
                 "s.py": 'KEY = os.getenv("WEBHOOK_SECRET", "x9Kp2Lm7Qr4Zt8Wv")\nX = os.getenv("SECRET_KEY", "dev-insecure-change-me")\n',
                 "a.properties": "spring.datasource.password=${DB_PASS:Mv3$reed7Kq}\nversion=${VERSION:1.2.3}\n"}
        vals = [v for _, v in run("r2g_envdefault", files)]
        self.assertEqual(sorted(vals), sorted(["Lr5#quill9Tx", "x9Kp2Lm7Qr4Zt8Wv", "Mv3$reed7Kq"]))


    def test_code_fallbacks(self):
        files = {"a.rb": 'TOKEN = ENV.fetch("API_TOKEN", "Rb7Kq2Lm9Zx4Wv8Np")\n',
                 "b.js": 'const k = process.env.SERVICE_SECRET || "Js3Wq8Er5Ty1Ui7Op";\n',
                 "c.py": 'self.assertFalse(f.has_error("password1", "anything"))\n'}
        vals = sorted(v for _, v in run("r2g_envdefault", files))
        self.assertEqual(vals, ["Js3Wq8Er5Ty1Ui7Op", "Rb7Kq2Lm9Zx4Wv8Np"])


class TupleTest(unittest.TestCase):
    def test_arrays(self):
        files = {"a.toml": 'logins = [\n  ["eu", "ops", "Fern?2207Lk"],\n  ["dev", "dev", "dev"],\n]\n',
                 "b.yaml": 'locales: [["de", "Deutsch"], ["en", "English"]]\n'}
        self.assertEqual(run("r2g_tuple", files), [("a.toml", "Fern?2207Lk")])


class DeobfTest(unittest.TestCase):
    def test_transforms(self):
        import codecs
        enc = codecs.encode("Kq7Lm2Np9Zx4Vb", "rot_13")
        files = {"a.js": f'const helper = unrot("{enc}");\n',
                 "b.py": 'EGG = codecs.decode("Unir n avpr qnl", "rot_13")\n',
                 "c.sh": "T=\"$(printf '%s' '" + "Zt9Wq3Lp7Mn2Xc5V"[::-1] + "' | rev)\"\n"
                         "U=\"$(echo '" + codecs.encode("Pw8Kd!Rt5Ln", "rot_13") + "' | tr 'A-Za-z' 'N-ZA-Mn-za-m')\"\n"}
        import base64
        chained = base64.b64encode("Hq4Wz8Lp2Xs6Vn".encode()).decode()[::-1]
        files["d.sh"] = "K=\"$(echo '" + chained + "' | rev | base64 -d)\"\n"
        vals = [v for _, v in run("r2g_deobf", files)]
        self.assertIn(chained, vals)
        self.assertIn(enc, vals)
        self.assertIn("Zt9Wq3Lp7Mn2Xc5V"[::-1], vals)
        self.assertIn(codecs.encode("Pw8Kd!Rt5Ln", "rot_13"), vals)
        self.assertNotIn("Unir n avpr qnl", vals)


class AliasConnTest(unittest.TestCase):
    def test_alias(self):
        files = {"c.yaml": 'x-ref: &ref "Hy6#Jt4Lk2Qp"\nsvc:\n  db_password: *ref\nother: &o "plain"\nname: *o\n'}
        self.assertEqual(run("r2g_alias", files), [("c.yaml", "Hy6#Jt4Lk2Qp")])

    def test_conn(self):
        files = {"a.env": "CACHE=rediss://:Gm4!Rw8Tz@10.9.8.7:6380/0\n",
                 "b.java": 'String u = "jdbc:oracle:thin:app/Kc7.Vb2Nq@//db.corp.example:1521/X";\n',
                 "c.sh": "cat > ~/.pgpass <<EOF\ndb.corp.example:5432:app:svc:Tq3#Wl9Zm\nEOF\n",
                 "d.json": '{"dep": "lodash/fp@4.17.21"}\n'}
        vals = [v for _, v in run("r2g_conn", files)]
        self.assertEqual(sorted(vals), sorted(["Gm4!Rw8Tz", "Kc7.Vb2Nq", "Tq3#Wl9Zm"]))


class CookiePairTest(unittest.TestCase):
    def test_cookie_and_endpoint_pairs(self):
        files = {"a.http": "GET / HTTP/1.1\nCookie: _ga=GA1.2.33; sessionid=q7wz2lk9xv4nt8rb5mc1hy6pd3; lang=de\n",
                 "b.js": 'const ep = ["https://api.corp.example/v2", "Zq8Wv3Lt6Nm1Xr4Kp7Hs2Yd5"];\n'
                         'const local = ["https://cdn.example/x", "jquery-3.7.1.min.js"];\n'}
        self.assertEqual(run("r2g_cookie", files), [("a.http", "q7wz2lk9xv4nt8rb5mc1hy6pd3")])
        self.assertEqual(run("r2g_endpoint_pair", files), [("b.js", "Zq8Wv3Lt6Nm1Xr4Kp7Hs2Yd5")])

    def test_login_pair(self):
        files = {"a.md": "2. Log in to the console with `admin` / `kiwi.pinned.felsen`.\n"}
        self.assertEqual(run("r2g_lexicon", files), [("a.md", "kiwi.pinned.felsen")])


class PlaceholderKeepTest(unittest.TestCase):
    def test_low_diversity(self):
        registry.load_components()
        ctx = Context(None, {"a.env": "T=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\nU=ghp_Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4\n"}, {})
        a = ctx.candidate("a.env", 2, 42, score=0.9, source="known_tokens")
        b = ctx.candidate("a.env", 45, 85, score=0.9, source="known_tokens")
        registry.get("r2g_placeholder_keep")(ctx, [a, b], {})
        self.assertEqual([a.decision, b.decision], ["keep", ""])


if __name__ == "__main__":
    unittest.main()
