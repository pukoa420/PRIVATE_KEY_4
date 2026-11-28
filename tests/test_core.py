"""Core gateway tests:  python3 -m unittest tests.test_core   (from the repo root)

Covers byte-exact round trip on 20 open dev repos with an aggressive config, placeholder collisions,
group all-or-nothing, the no-newline rule, placeholder consistency, the integrity guards, and parity
of configs/baseline-starter.json with starter/detectors.py `regex`.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gateway import masker, pipeline, syntax  # noqa: E402
from gateway.pipeline import Candidate, Context  # noqa: E402

BENCH = ROOT / "bench" / "dev"
SPLIT = ROOT / "scoring" / "split.json"


def open_repos(n=20):
    if not SPLIT.exists() or not BENCH.exists():
        return []
    names = [r for r in json.loads(SPLIT.read_text())["open"] if (BENCH / r).is_dir()]
    return sorted(names)[:n]


def write_repo(root: Path, files: dict):
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def roundtrip(test, repo: Path, config: dict, tmp: Path):
    out, back, mp = tmp / "out", tmp / "back", tmp / "map.json"
    masker.sanitize(repo, out, mp, config, mellum=None)
    masker.restore(out, back, mp)
    orig = masker.list_files(repo)
    test.assertEqual(orig, masker.list_files(out), f"{repo.name}: sanitized file set differs")
    test.assertEqual(orig, masker.list_files(back), f"{repo.name}: restored file set differs")
    mapping = json.loads(mp.read_text())
    for rel in orig:
        a = (repo / rel).read_bytes()
        test.assertEqual(a, (back / rel).read_bytes(), f"{repo.name}/{rel}: round trip not byte-exact")
        test.assertEqual(a.count(b"\n"), (out / rel).read_bytes().count(b"\n"), f"{repo.name}/{rel}: line count")
    values = list(mapping.values())
    test.assertEqual(len(values), len(set(values)), f"{repo.name}: one value got several placeholders")
    return out, mapping


def ctx_for(files: dict, config=None) -> Context:
    return Context(Path("."), files, config=config or {"pipeline": [], "threshold": 0.5})


def cand(ctx, rel, value, nth=0, **kw):
    text = ctx.files[rel]
    s = -1
    for _ in range(nth + 1):
        s = text.index(value, s + 1)
    return Candidate(rel, s, s + len(value), value, **kw)


class RoundTripOpen(unittest.TestCase):
    def test_roundtrip_20_open_repos_aggressive(self):
        repos = open_repos(20)
        if not repos:
            self.skipTest("bench/dev or scoring/split.json missing")
        config = pipeline.load_config(str(ROOT / "configs" / "core-aggressive.json"))
        total = 0
        for name in repos:
            with tempfile.TemporaryDirectory() as t:
                _, mapping = roundtrip(self, BENCH / name, config, Path(t))
                total += len(mapping)
        self.assertGreater(total, 100, "aggressive config should mask a lot")


class Placeholders(unittest.TestCase):
    def test_collision_picks_new_prefix(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            repo = t / "repo"
            write_repo(repo, {
                "README.md": "docs mention <PGW_PASSWORD_0001> and <PGW1_TOKEN_0001> literally\n",
                "conf.env": "password=SuperSecretValue42\n",
            })
            cfg = {"pipeline": [{"use": "keyword_assign"}], "threshold": 0.5}
            out, mapping = roundtrip(self, repo, cfg, t)
            self.assertTrue(mapping)
            for ph in mapping:
                self.assertFalse(ph.startswith("<PGW_") or ph.startswith("<PGW1_"), ph)
            self.assertIn("<PGW_PASSWORD_0001>", (out / "README.md").read_text())

    def test_restore_replaces_only_issued(self):
        mapping = {"<PGW_X_0001>": "alpha", "<PGW_Y_0002>": "beta"}
        text = "<PGW_X_0001> <PGW_X_0002> <PGW_X_00011> <<PGW_Y_0002>> <pgw_x_0001> <PGW_X_0001"
        self.assertEqual(masker.restore_text(text, mapping),
                         "alpha <PGW_X_0002> <PGW_X_00011> <beta> <pgw_x_0001> <PGW_X_0001")

    def test_consistency_same_value_same_placeholder(self):
        files = {"a.env": "TOKEN=abcDEF123456\n", "b.yaml": "x: abcDEF123456\n"}
        ctx = ctx_for(files)
        masked = [cand(ctx, "a.env", "abcDEF123456", kind="token"),
                  cand(ctx, "b.yaml", "abcDEF123456", kind="password")]
        plan = masker.plan_masks(ctx, masked)
        new, mapping = masker.apply_plan(files, plan, "PGW")
        self.assertEqual(len(mapping), 1)
        ph = next(iter(mapping))
        self.assertEqual(new["a.env"], f"TOKEN={ph}\n")
        self.assertEqual(new["b.yaml"], f"x: {ph}\n")
        self.assertRegex(ph, r"^<PGW_TOKEN_\d{4}>$")

    def test_surrogateescape_and_binary(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            repo = t / "repo"
            write_repo(repo, {
                "latin1.cfg": b"name=\xe9t\xe9\npassword=Wq9\xff\xfezz77\n",
                "blob.bin": b"\x00\x01password=NotMaskedInBinary99\x00",
                "empty.txt": b"",
            })
            cfg = {"pipeline": [{"use": "keyword_assign"}], "threshold": 0.5}
            out, mapping = roundtrip(self, repo, cfg, t)
            self.assertEqual((out / "blob.bin").read_bytes(), (repo / "blob.bin").read_bytes())
            self.assertNotIn(b"Wq9", (out / "latin1.cfg").read_bytes())


class Selection(unittest.TestCase):
    def test_group_all_or_nothing(self):
        mk = lambda v, **kw: Candidate("f", 0, 1, v, **kw)  # noqa: E731
        a = mk("a", score=0.9, group="g")
        b = mk("b", score=0.1, group="g")
        c = mk("c", score=0.1, group="g", decision="keep")
        d = mk("d", score=0.1, group="h")
        e = mk("e", score=0.2, decision="mask")
        f = mk("f", score=0.99, decision="keep")
        g = mk("g", score=0.5)
        got = {x.value for x in pipeline.select([a, b, c, d, e, f, g], 0.5)}
        self.assertEqual(got, {"a", "b", "c", "e", "g"})

    def test_group_masked_together_in_output(self):
        files = {"k.pem": "-----BEGIN RSA PRIVATE KEY-----\nAAAA1111\nBBBB2222\n-----END RSA PRIVATE KEY-----\n"}
        ctx = ctx_for(files)
        cands = [cand(ctx, "k.pem", "AAAA1111", score=0.9, group="pem1"),
                 cand(ctx, "k.pem", "BBBB2222", score=0.0, group="pem1")]
        plan = masker.plan_masks(ctx, pipeline.select(cands, 0.5))
        new, mapping = masker.apply_plan(files, plan, "PGW")
        self.assertEqual(set(mapping.values()), {"AAAA1111", "BBBB2222"})

    def test_never_mask_newline(self):
        files = {"a.txt": "secret=abc\ndef ghi\n"}
        ctx = ctx_for(files)
        c = Candidate("a.txt", 7, 14, files["a.txt"][7:14], score=1.0)
        self.assertIn("\n", c.value)
        plan = masker.plan_masks(ctx, [c])
        self.assertEqual(plan, {})
        new, mapping = masker.apply_plan(files, plan, "PGW")
        self.assertEqual(new, {})
        self.assertEqual(mapping, {})

    def test_overlapping_spans_merge(self):
        files = {"a.txt": "key=ABCDEFGHIJKL\n"}
        ctx = ctx_for(files)
        cands = [cand(ctx, "a.txt", "ABCDEFGH"), cand(ctx, "a.txt", "EFGHIJKL")]
        plan = masker.plan_masks(ctx, cands)
        new, mapping = masker.apply_plan(files, plan, "PGW")
        self.assertEqual(list(mapping.values()), ["ABCDEFGHIJKL"])


class Guards(unittest.TestCase):
    def plan_values(self, files, pairs):
        ctx = ctx_for(files)
        cands = [cand(ctx, p[0], p[1], p[2] if len(p) > 2 else 0) for p in pairs]
        plan = masker.plan_masks(ctx, cands)
        new, mapping = masker.apply_plan(files, plan, "PGW")
        return new, set(mapping.values())

    def test_yaml_keys_comments_indicators(self):
        y = "auth:\n  bootstrap:\n    name: x\n  sa-token: #comment\n  pw: *alias\n  pw2: 's3cr3tVal'\n  t: ok12\n"
        _, vals = self.plan_values({"c.yaml": y}, [("c.yaml", "bootstrap:"), ("c.yaml", "name:"),
                                                   ("c.yaml", "#comment"), ("c.yaml", "*alias"),
                                                   ("c.yaml", "'s3cr3tVal'"), ("c.yaml", "ok12")])
        self.assertEqual(vals, {"s3cr3tVal", "ok12"})

    def test_key_followed_by_colon(self):
        _, vals = self.plan_values({"a.yml": "  client:\n    secret: value1234\n"},
                                   [("a.yml", "client"), ("a.yml", "value1234")])
        self.assertEqual(vals, {"value1234"})

    def test_json_parse_verification(self):
        j = '{"password": "hunter2hunter2",\n "n": [12345],\n "k": "v"}\n'
        new, vals = self.plan_values({"a.json": j}, [("a.json", "345]"), ("a.json", "hunter2hunter2"),
                                                     ("a.json", '"v"}')])
        self.assertEqual(vals, {"hunter2hunter2"})
        self.assertTrue(syntax.CHECKERS["json"](masker.PH_TOKEN.sub("0", new["a.json"])))

    def test_verifier_bisection(self):
        text = '{"a": "x1", "b": [1, 2], "c": "x3"}'
        spans = [(text.index("x1"), text.index("x1") + 2, "t"), (text.index("1, 2]"), text.index("1, 2]") + 5, "t"),
                 (text.index("x3"), text.index("x3") + 2, "t")]
        kept = masker.Verifier().run("json", text, spans, lambda off: 0)   # no line info -> bisection
        self.assertEqual([text[s:e] for s, e, _ in kept], ["x1", "x3"])

    def test_python_regions_and_verification(self):
        py = 'import os\nTOKEN = "abcd1234efgh"  # note zzTop99\nos.environ.get(TOKEN)\nx = f"{user.name1}"\n'
        _, vals = self.plan_values({"m.py": py}, [("m.py", "abcd1234efgh"), ("m.py", "environ"),
                                                  ("m.py", "zzTop99"), ("m.py", "name1")])
        self.assertEqual(vals, {"abcd1234efgh", "zzTop99"})

    def test_js_only_inside_literals(self):
        js = 'const apiKey = "AKIAABCDEFGHIJKLMNOP"; // note XYZsecret99\nfunction fooBar12345() { return 42; }\n'
        _, vals = self.plan_values({"a.js": js}, [("a.js", "AKIAABCDEFGHIJKLMNOP"), ("a.js", "XYZsecret99"),
                                                  ("a.js", "fooBar12345"), ("a.js", "apiKey")])
        self.assertEqual(vals, {"AKIAABCDEFGHIJKLMNOP", "XYZsecret99"})

    def test_js_template_expressions_and_numbers(self):
        js = 'const a = `pre ${obj.fieldName} post-text99`;\nconst n = 12345, m = 67890;\n'
        _, vals = self.plan_values({"a.mjs": js}, [("a.mjs", "fieldName"), ("a.mjs", "post-text99"),
                                                   ("a.mjs", "123"), ("a.mjs", "67890")])
        self.assertEqual(vals, {"post-text99", "67890"})

    def test_yaml_anchor_and_alias_names(self):
        y = "base: &defaults\n  a: 1\nother:\n  <<: *defaults\n  pw: realvalue77\n"
        _, vals = self.plan_values({"a.yaml": y}, [("a.yaml", "defaults"), ("a.yaml", "defaults", 1),
                                                   ("a.yaml", "realvalue77")])
        self.assertEqual(vals, {"realvalue77"})

    def test_escapes_not_cut(self):
        j = '{"a": "pre\\"Secret99xx"}\n'
        ctx = ctx_for({"a.json": j})
        s = j.index('"Secret99xx')
        c = Candidate("a.json", s, s + 11, j[s:s + 11])          # starts at the escaped quote
        plan = masker.plan_masks(ctx, [c])
        new, mapping = masker.apply_plan(ctx.files, plan, "PGW")
        self.assertTrue(syntax.CHECKERS["json"](masker.PH_TOKEN.sub("0", new["a.json"])))
        self.assertEqual(masker.restore_text(new["a.json"], mapping), j)

    def test_quotes_kept(self):
        _, vals = self.plan_values({"a.txt": "x = 'quoted-secret-1'\n"}, [("a.txt", "'quoted-secret-1'")])
        self.assertEqual(vals, {"quoted-secret-1"})


class StarterParity(unittest.TestCase):
    def test_same_spans_as_starter_regex(self):
        repos = open_repos(8)
        if not repos:
            self.skipTest("bench/dev missing")
        spec = importlib.util.spec_from_file_location("starter_detectors", ROOT / "starter" / "detectors.py")
        det = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(det)
        config = pipeline.load_config(str(ROOT / "configs" / "baseline-starter.json"))
        for name in repos:
            _, _, files, _ = masker.load_repo(BENCH / name)
            ctx = Context(BENCH / name, files, config=config)
            ours = {(c.file, c.start, c.end) for c in pipeline.run_pipeline(ctx)}
            theirs = {(rel, s, e) for rel, spans in det.regex(BENCH / name, files).items() for s, e in spans}
            self.assertEqual(ours, theirs, name)


class Budget(unittest.TestCase):
    def test_url_credentials_linear_and_faithful(self):
        import random
        import time
        from gateway.components import starter_regex as sr
        rnd = random.Random(7)
        alpha = "ab:/@xZ9.+-'\" \n"
        for _ in range(3000):
            s = "".join(rnd.choice(alpha) for _ in range(rnd.randint(0, 50)))
            if rnd.random() < 0.5:
                s += "postgres://user:pass@host " + s
            self.assertEqual([m.span(1) for m in sr.URL_CRED_RE.finditer(s)],
                             [m.span(1) for m in sr.url_cred_matches(s)], s)
        hexdump = "0f" * 500000 + " https://u:pw12@h\n"     # quadratic for the plain finditer
        t = time.monotonic()
        self.assertEqual(len(list(sr.url_cred_matches(hexdump))), 1)
        self.assertLess(time.monotonic() - t, 2.0)


class Cli(unittest.TestCase):
    def test_cli_env_config(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            repo = t / "repo"
            write_repo(repo, {"app/settings.py": 'DB_PASSWORD = "pa55w0rd-xyz"\n'})
            env = dict(os.environ, GATEWAY_CONFIG="configs/baseline-starter.json", MELLUM_MODE="off")
            cli = [sys.executable, str(ROOT / "gateway" / "cli.py")]
            r = subprocess.run(cli + ["sanitize", "--in", str(repo), "--out", str(t / "o"), "--map", str(t / "m.json")],
                               cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("pa55w0rd", (t / "o" / "app/settings.py").read_text())
            r = subprocess.run(cli + ["restore", "--in", str(t / "o"), "--out", str(t / "b"), "--map", str(t / "m.json")],
                               cwd="/", env={"PATH": os.environ.get("PATH", "")}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((t / "b" / "app/settings.py").read_bytes(), (repo / "app/settings.py").read_bytes())


if __name__ == "__main__":
    unittest.main()
