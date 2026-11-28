"""R2-04 robustness: step time caps, the sanitize supervisor with its verbatim fallback, odd encodings and
degenerate repos. No network, no dev data (every value is invented here).

    python3 -m unittest discover -s tests -p test_r204_robustness.py
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gateway import cli, masker, pipeline, registry  # noqa: E402
from gateway.pipeline import Context  # noqa: E402

CONFIG = str(ROOT / "configs" / "R2-01-tuned.json")


@registry.register("_r204_test_spin")
def _spin(ctx, cands, params):
    cands.append(ctx.candidate("a.txt", 0, 4, kind="password", score=0.9, source="_r204_test_spin"))
    t = time.monotonic()
    while time.monotonic() - t < 30:          # a runaway component that swallows ordinary exceptions
        try:
            sum(range(1000))
        except Exception:  # noqa: BLE001
            pass
    return cands


@registry.register("_r204_test_tag")
def _tag(ctx, cands, params):
    for c in cands:
        c.features["tagged"] = True


def write_repo(root: Path, files: dict):
    root.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def read_repo(root: Path) -> dict:
    if not root.exists():
        return {}
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class StepCapTest(unittest.TestCase):
    def test_runaway_step_is_interrupted_and_pipeline_continues(self):
        cfg = {"pipeline": [{"use": "_r204_test_spin", "max_s": 0.5}, {"use": "_r204_test_tag"}], "threshold": 0.5}
        ctx = Context(None, {"a.txt": "abcd efgh\n"}, config=cfg)
        t = time.monotonic()
        with redirect_stderr(io.StringIO()) as err:
            cands = pipeline.run_pipeline(ctx)
        self.assertLess(time.monotonic() - t, 5)
        self.assertIn("interrupted", err.getvalue())
        self.assertEqual(len(cands), 1)                    # what the step appended before the cap is kept
        self.assertTrue(cands[0].features.get("tagged"))  # later steps still run

    def test_soft_budget_skips_generators_but_runs_filters(self):
        cfg = {"pipeline": [{"use": "_r204_test_tag"}, {"use": "dedupe"}], "pipeline_budget_s": 0,
               "threshold": 0.5}
        ctx = Context(None, {"a.txt": "x\n"}, config=cfg)
        with redirect_stderr(io.StringIO()) as err:
            pipeline.run_pipeline(ctx)
        self.assertIn("step 0 _r204_test_tag: skipped", err.getvalue())
        self.assertIn("step 1 dedupe: 0 -> 0", err.getvalue())


FILES = {
    "crlf.py": b'PASSWORD = "Qw7-unit-pass-Zx"\r\nHOST = "db.prod.internal"\r\n',
    "bom.json": b'\xef\xbb\xbf{"api_key": "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY"}\n',
    "latin1.properties": "# f\xfcr M\xfcnchen\npassword=Unit\xe9Pass99\n".encode("latin-1"),
    "cr_only.txt": b"password=Unit-pass-77\rtoken=zz\r",
    "deep.json": b"[" * 100000 + b"]" * 100000 + b"\n",
    "deep_obj.json": b'{"a":' * 20000 + b'"x"' + b"}" * 20000 + b"\n",
    "empty.yaml": b"",
    "blob.bin": bytes(range(256)) * 4,
    "long.txt": b"A" * 300000 + b"\n" + b"\\" * 100001 + b"\n",
    "no_nl.py": b'TOKEN = "ghp_' + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + b'"',
}


class EndToEndTest(unittest.TestCase):
    def _sanitize(self, files, env=None):
        tmp = Path(tempfile.mkdtemp())
        src, out, back, mp = tmp / "in", tmp / "out", tmp / "back", tmp / "map.json"
        write_repo(src, files)
        e = dict(os.environ, MELLUM_MODE="off", **(env or {}))
        cmd = [sys.executable, str(ROOT / "gateway" / "cli.py"), "--config", CONFIG]
        r = subprocess.run(cmd + ["sanitize", "--in", str(src), "--out", str(out), "--map", str(mp)],
                           capture_output=True, text=True, env=e, timeout=200)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        r2 = subprocess.run(cmd + ["restore", "--in", str(out), "--out", str(back), "--map", str(mp)],
                            capture_output=True, text=True, env=e, timeout=200)
        self.assertEqual(r2.returncode, 0, r2.stderr[-2000:])
        self.assertEqual(read_repo(back), read_repo(src))
        o = read_repo(out)
        for rel, data in read_repo(src).items():
            self.assertEqual(o[rel].count(b"\n"), data.count(b"\n"), rel)
        return o, json.loads(mp.read_text()), r.stderr

    def test_odd_encodings_round_trip(self):
        out, mapping, err = self._sanitize(FILES)
        self.assertNotIn("Traceback", err)
        self.assertTrue(mapping)                                # something was masked
        self.assertNotIn(b"Qw7-unit-pass-Zx", out["crlf.py"])  # CRLF does not hide a password
        self.assertNotIn(b"aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY", out["bom.json"])

    def test_empty_repo(self):
        out, mapping, _ = self._sanitize({})
        self.assertEqual((out, mapping), ({}, {}))

    def test_supervisor_timeout_writes_verbatim_copy(self):
        out, mapping, err = self._sanitize(FILES, env={"GATEWAY_HARD_S": "0.01"})
        self.assertEqual(mapping, {})
        self.assertEqual(out, FILES)
        self.assertIn("verbatim copy", err)

    def test_safe_mode_child(self):
        tmp = Path(tempfile.mkdtemp())
        src, out, mp = tmp / "in", tmp / "out", tmp / "map.json"
        write_repo(src, {"k.txt": b"token ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8 and password=Unit-pass-77\n"})
        old = dict(os.environ)
        os.environ.update(PGW_CHILD="1", PGW_SAFE="1", MELLUM_MODE="off")
        try:
            with redirect_stderr(io.StringIO()) as err:
                rc = cli.main(["--config", CONFIG, "sanitize", "--in", str(src), "--out", str(out), "--map", str(mp)])
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(rc, 0)
        self.assertIn("safe mode", err.getvalue())
        text = (out / "k.txt").read_bytes()
        self.assertNotIn(b"ghp_a1B2", text)                     # exact vendor format still masked
        self.assertIn(b"Unit-pass-77", text)                    # broad generators are off in safe mode

    def test_copy_verbatim(self):
        tmp = Path(tempfile.mkdtemp())
        write_repo(tmp / "in", FILES)
        with redirect_stderr(io.StringIO()):
            masker.copy_verbatim(tmp / "in", tmp / "out", tmp / "m" / "map.json")
        self.assertEqual(read_repo(tmp / "out"), FILES)
        self.assertEqual(json.loads((tmp / "m" / "map.json").read_text()), {})


if __name__ == "__main__":
    unittest.main()
