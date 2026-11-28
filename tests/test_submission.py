"""Submission bundle (tools/make_submission.py) and the official-mode Mellum client it relies on.
No Docker, no network, no key: the bundle is run from a temporary copy with `python -I`.

    python3 -m unittest discover -s tests -p test_submission.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "tools"))

import make_submission  # noqa: E402
from gateway import mellum  # noqa: E402
from gateway.mellum import MellumClient  # noqa: E402
from test_mellum import FakeServer  # noqa: E402

REPO = {
    "src/app.py": b'API_PASSWORD = "unit-Pw-55-zz-q1"\nx = 1\n',
    "conf/app.json": b'{\n  "token": "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY",\n  "port": 80\n}\n',
    "notes.txt": b"nothing here\r\nsecond\r\n",
    "blob.bin": bytes(range(256)),
}


def make(cfg, out, *extra):
    buf = io.StringIO()
    with redirect_stdout(buf), redirect_stderr(io.StringIO()):
        rc = make_submission.main([cfg, "--out", str(out), *extra])
    return rc, buf.getvalue()


def write_repo(d: Path):
    for rel, data in REPO.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def clean_env(**kw):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("PYTHON", "MELLUM_", "GATEWAY_")) and k.lower() not in
           ("http_proxy", "https_proxy", "no_proxy", "all_proxy")}
    env.update(kw)
    return env


class FakeProxy:
    """Records the first request line of every connection and refuses it (403), like an egress proxy that
    does not allow the host."""

    def __init__(self):
        self.lines = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                data = b""
                conn.settimeout(5)
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.lines.append(data.split(b"\r\n", 1)[0].decode("latin-1"))
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass

    def close(self):
        self._stop = True
        self.sock.close()


class Bundle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.det = cls.base / "det"
        cls.hyb = cls.base / "hyb"
        assert make("baseline-starter", cls.det, "--no-selftest")[0] == 0
        assert make("H-00-starter-verify", cls.hyb, "--no-selftest")[0] == 0

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_layout_and_dockerfile(self):
        for b, cfg, mode in ((self.det, "baseline-starter.json", "off"), (self.hyb, "H-00-starter-verify.json", "official")):
            names = {p.relative_to(b).as_posix() for p in b.rglob("*") if p.is_file()}
            for need in ("Dockerfile", ".dockerignore", "entrypoint.py", "selftest.py", "SUBMISSION.json",
                         "gateway/cli.py", "gateway/mellum.py", "gateway/components/__init__.py", f"configs/{cfg}"):
                self.assertIn(need, names)
            self.assertEqual([n for n in names if n.startswith("configs/")], [f"configs/{cfg}"])
            self.assertFalse(any("__pycache__" in n or n.endswith(".pyc") for n in names))
            self.assertNotIn("gateway/Dockerfile", names)
            df = (b / "Dockerfile").read_text()
            self.assertIn("FROM python:3.12-slim@sha256:", df)
            self.assertIn(f"GATEWAY_CONFIG=/app/configs/{cfg}", df)
            self.assertIn(f"MELLUM_MODE={mode}", df)
            self.assertIn('ENTRYPOINT ["python", "/app/entrypoint.py"]', df)
            code = [ln for ln in df.splitlines() if ln and not ln.startswith("#")]
            self.assertFalse(any(w in ln for ln in code for w in ("pip ", "apt", "curl", "wget", "MELLUM_KEY", "MELLUM_URL")),
                             "no installs, no key, no URL baked into the image")
            man = json.loads((b / "SUBMISSION.json").read_text())
            self.assertEqual(man["mellum_mode"], mode)
            self.assertIn("gateway/cli.py", man["files"])

    def test_check_and_refusals(self):
        self.assertEqual(make("H-00-starter-verify", self.hyb, "--check")[0], 0)
        self.assertEqual(make("baseline-starter", self.hyb, "--check")[0], 1)     # other config
        with self.assertRaises(SystemExit):
            make("H-00-starter-verify", self.base / "x", "--mellum-mode", "live")
        with self.assertRaises(SystemExit):
            make("H-00-starter-verify", self.base / "y", "--budget-s", "299")
        junk = self.base / "junk"
        junk.mkdir()
        (junk / "keep.txt").write_text("not a bundle")
        with self.assertRaises(SystemExit):
            make("baseline-starter", junk)
        self.assertTrue((junk / "keep.txt").exists())

    def test_selftest_isolated(self):
        out = self.base / "selftested"
        rc, msg = make("baseline-starter", out)          # runs selftest.py from a copy with python -I
        self.assertEqual(rc, 0)
        self.assertIn("Dockerfile path to submit", msg)

    def run_bundle(self, bundle, env, tmp):
        app = tmp / "app"
        shutil.copytree(bundle, app)
        src, out, back, mp = tmp / "in", tmp / "out", tmp / "back", tmp / "m" / "mapping.json"
        write_repo(src)
        mp.parent.mkdir()
        cfg = next((app / "configs").glob("*.json"))
        env = dict(env, GATEWAY_CONFIG=str(cfg))
        t = time.monotonic()
        r = subprocess.run([sys.executable, "-I", str(app / "entrypoint.py"), "sanitize", "--in", str(src),
                            "--out", str(out), "--map", str(mp)], env=env, cwd=tmp, capture_output=True, text=True,
                           timeout=120)
        dt = time.monotonic() - t
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        r2 = subprocess.run([sys.executable, "-I", str(app / "entrypoint.py"), "restore", "--in", str(out),
                             "--out", str(back), "--map", str(mp)], env=clean_env(GATEWAY_CONFIG=str(cfg)), cwd=tmp,
                            capture_output=True, text=True, timeout=120)
        self.assertEqual(r2.returncode, 0, r2.stderr[-2000:])
        for rel, data in REPO.items():
            self.assertEqual((back / rel).read_bytes(), data, rel)
        return {rel: (out / rel).read_bytes() for rel in REPO}, r.stderr, dt

    def test_hybrid_bundle_calls_mellum_url_model_key_from_env(self):
        srv = FakeServer()
        try:
            with tempfile.TemporaryDirectory() as t:
                env = clean_env(MELLUM_MODE="official", MELLUM_URL=srv.url, MELLUM_MODEL="mellum",
                                MELLUM_KEY="unit-test-key")
                outs, err, _ = self.run_bundle(self.hyb, env, Path(t))
        finally:
            srv.close()
        self.assertTrue(srv.requests, "the hybrid bundle asked Mellum")
        self.assertEqual({r["model"] for r in srv.requests}, {"mellum"})
        self.assertEqual(set(srv.auth), {"Bearer unit-test-key"})
        self.assertNotIn("unit-test-key", err)
        self.assertIn("mellum: official", err)

    def test_https_proxy_honoured_and_fail_closed(self):
        """Default URL is the official https endpoint; HTTPS_PROXY is used (CONNECT through the proxy); a
        refusing proxy = no verdicts = the same output as Mellum off, within seconds (breaker)."""
        proxy = FakeProxy()
        try:
            with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
                env = clean_env(MELLUM_MODE="official", MELLUM_KEY="unit-test-key",
                                HTTPS_PROXY=f"http://127.0.0.1:{proxy.port}")
                outs, err, dt = self.run_bundle(self.hyb, env, Path(t1))
                outs_off, _, _ = self.run_bundle(self.hyb, clean_env(MELLUM_MODE="off"), Path(t2))
        finally:
            proxy.close()
        self.assertTrue(proxy.lines, "nothing went through HTTPS_PROXY")
        self.assertTrue(all(ln.startswith("CONNECT tum-hackathon-api.labs.jb.gg:443 ") for ln in proxy.lines), proxy.lines)
        self.assertEqual(outs, outs_off)
        self.assertLess(dt, 60)
        self.assertNotIn("unit-test-key", err)


class Ownership(unittest.TestCase):
    """entrypoint.fix_ownership: as root, hand root-owned outputs to the owner of --out / the map's dir."""

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "needs a non-root test user")
    def test_fix_ownership(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("pgw_entrypoint", make_submission.TEMPLATE / "entrypoint.py")
        ep = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ep)
        with tempfile.TemporaryDirectory() as t:
            out, mapdir = Path(t, "out"), Path(t, "map")
            (out / "a" / "b").mkdir(parents=True)
            (out / "a" / "b" / "f.txt").write_text("x")
            (out / "g.txt").write_text("y")
            mapdir.mkdir()
            (mapdir / "mapping.json").write_text("{}")
            me = os.stat(out)
            calls = []
            real_lstat = os.lstat

            class St:
                def __init__(self, p):
                    s = real_lstat(p)
                    self.st_uid, self.st_gid, self.st_mode = 0, 0, s.st_mode   # pretend root wrote it

            orig = (ep.os.geteuid, ep.os.lchown, ep.os.lstat)
            ep.os.geteuid, ep.os.lchown, ep.os.lstat = (lambda: 0), (lambda p, u, g: calls.append((p, u, g))), St
            try:
                n = ep.fix_ownership(["sanitize", "--in", "/in", "--out", str(out), "--map", str(mapdir / "mapping.json")])
                n_restore = ep.fix_ownership(["restore", "--in", "/in", "--out", str(out), "--map", str(mapdir / "mapping.json")])
            finally:
                ep.os.geteuid, ep.os.lchown, ep.os.lstat = orig
            got = {os.path.relpath(p, t) for p, u, g in calls}
            self.assertEqual(n, 5)
            self.assertEqual(n_restore, 4)                   # restore never touches the (read-only) map
            self.assertTrue({"out/a", "out/a/b", "out/a/b/f.txt", "out/g.txt", "map/mapping.json"} <= got)
            self.assertEqual({(u, g) for _, u, g in calls}, {(me.st_uid, me.st_gid)})
            self.assertEqual(ep.fix_ownership(["sanitize", "--out", str(out)]), 0)   # not root: no-op


class OfficialClient(unittest.TestCase):
    def test_defaults(self):
        c = MellumClient.from_env({"MELLUM_MODE": "official"})
        self.assertEqual(c.urls, [mellum.OFFICIAL_URL])
        self.assertEqual(mellum.OFFICIAL_URL, "https://tum-hackathon-api.labs.jb.gg")
        self.assertEqual(c.model, "JetBrains/Mellum2.1-12B-A2.5B-Thinking")
        self.assertEqual(c.real_parallel, 2)
        self.assertEqual(c.breaker_fails, 4)
        self.assertIsNone(c.sim)
        c = MellumClient.from_env({"MELLUM_MODE": "official", "MELLUM_URL": "http://mellum.test:8000", "MELLUM_MODEL": "m"})
        self.assertEqual((c.urls, c.model), (["http://mellum.test:8000"], "m"))

    def test_breaker_unreachable_endpoint(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()                                    # nothing listens there: connection refused
        c = MellumClient(urls=(f"http://127.0.0.1:{port}",), mode="official", budget_s=200, model="m")
        items = [{"file": "a.py", "value": f"v{i}", "line": f"x = 'v{i}'"} for i in range(200)]
        t = time.monotonic()
        with redirect_stderr(io.StringIO()):
            out = c.judge(items, prompt_version="t", batch_size=20)
        dt = time.monotonic() - t
        self.assertEqual(out, [None] * 200)
        self.assertTrue(c._breaker_open)
        self.assertGreater(c.stats["breaker_skips"], 0)
        self.assertLess(dt, 20)                      # without the breaker: 10 batches x ~16 s of retries
        c.cache.close()

    def test_breaker_resets_on_answer(self):
        srv = FakeServer()
        try:
            c = MellumClient(urls=(srv.url,), mode="official", budget_s=60, model="m", breaker_fails=2)
            c._net_fails = 1
            out = c.judge([{"file": "a.py", "value": "s_x", "line": "k = 's_x'"}], prompt_version="t")
            self.assertEqual(out, ["SECRET"])
            self.assertEqual(c._net_fails, 0)
            self.assertFalse(c._breaker_open)
            c.cache.close()
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
