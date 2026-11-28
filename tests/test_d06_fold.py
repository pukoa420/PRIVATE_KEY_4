"""D-06 string folding: constant string expressions are folded and every fragment is proposed in one group."""
import unittest

from gateway.components import d06_fold as D
from gateway.pipeline import Context


def run(files, shape=False):
    ctx = Context(".", files, {"threshold": 0.5})
    out = D.d06_fold(ctx, [], {"shape": shape})
    by = {}
    for c in out:
        by.setdefault(c.group, []).append(c.value)
    return sorted(by.values())


class FoldTest(unittest.TestCase):
    def test_python_vars_concat_and_join(self):
        got = run({"a.py": 'P_A = "Qwer"\nP_B = "ty77!x"\nSMTP_PASSWORD = P_A + P_B\n'
                           'x = {"password": "abc12" + "XYZ89"}\n'
                           'TOKEN = "".join(["k3Lm", "Np9Q", "rS2t"])\n'
                           'msg = "hello " + "world"\n'})
        self.assertIn(["Qwer", "ty77!x"], got)
        self.assertIn(["abc12", "XYZ89"], got)
        self.assertIn(["k3Lm", "Np9Q", "rS2t"], got)
        self.assertEqual(len(got), 3)

    def test_java_continuation_and_go_wrapper(self):
        got = run({"A.java": 'class A {\n  static final String HMAC_SECRET = "f00dBabe1234"\n      + "77aa99CCdd";\n}\n',
                   "b.go": '\t"password": []byte("Zq8wE" + "rT5yU1"),\n'})
        self.assertIn(["f00dBabe1234", "77aa99CCdd"], got)
        self.assertIn(["Zq8wE", "rT5yU1"], got)

    def test_shape_rule_bland_names(self):
        files = {"c.js": 'const aux = ["Ab12x", "Cd34y", "Ef56z"].join("");\n'
                         'let opaque = "zyx987WVU654".split("").reverse().join("");\n'
                         'const p = ["api", "v2", "items"].join("/");\n'}
        self.assertEqual(run(files), [])
        got = run(files, shape=True)
        self.assertIn(["Ab12x", "Cd34y", "Ef56z"], got)
        self.assertIn(["zyx987WVU654"], got)
        self.assertEqual(len(got), 2)

    def test_jwt_header_never_masked(self):
        got = run({"d.js": 'const h = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";\nconst b = "eyJzdWIiOiJ4eXoifQ";\n'
                           'const s = "Sg7hJk2LmN4pQr";\nconst serviceJwt = [h, b, s].join(".");\n'})
        self.assertEqual(got, [["eyJzdWIiOiJ4eXoifQ", "Sg7hJk2LmN4pQr"]])


if __name__ == "__main__":
    unittest.main()
