"""Self test of the submission bundle (runs during `docker build` and in tools/make_submission.py).

Sanitizes and restores a small synthetic repo with Mellum switched off (no network at build time) through
entrypoint.py, the same way the scorer calls the image, and checks the contract: every file comes out under
the same path, no line is added or removed, mapping.json is a placeholder -> value object, restore gives the
original bytes back. Exit code 0 = ok. Standard library only.

    python selftest.py [config.json]      (default: $GATEWAY_CONFIG)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

APP = Path(__file__).resolve().parent

# synthetic values only (made up for this test, not real credentials)
FILES = {
    "app/settings.py": b'import os\nDB_PASSWORD = "selftest-Pw-7731-qx"\nDEBUG = False\nHOST = os.environ.get("HOST", "0.0.0.0")\n',
    "config/app.json": b'{\n  "name": "demo",\n  "password": "selftest-Json-Pw-4410",\n  "port": 8080\n}\n',
    "deploy/values.yaml": b'db:\n  url: "postgres://svc:selftest-Url-Pw-9@db.example.invalid:5432/app"\n  pool: 5\n',
    "README.md": b"# demo\n\nNothing secret here.\n",
    "notes/latin1.txt": b"caf\xe9 password = 'selftest-latin1-pw'\r\nsecond line\r\n",
    "bin/blob.dat": bytes(range(256)) * 4,
    "empty.txt": b"",
}


def run(cmd, env):
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        sys.stderr.write(r.stderr[-4000:])
        raise SystemExit(f"selftest: {' '.join(cmd[1:3])} failed with exit code {r.returncode}")
    return r


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    env = dict(os.environ)
    if argv:
        env["GATEWAY_CONFIG"] = str(Path(argv[0]).resolve())
    if not env.get("GATEWAY_CONFIG"):
        raise SystemExit("selftest: no config (argument or GATEWAY_CONFIG)")
    env["MELLUM_MODE"] = "off"
    env.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="pgw-selftest-") as tmp:
        tmp = Path(tmp)
        src, out, back, mp = tmp / "in", tmp / "out", tmp / "restored", tmp / "map" / "mapping.json"
        for rel, data in FILES.items():
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        mp.parent.mkdir()
        entry = [sys.executable, str(APP / "entrypoint.py")]
        run(entry + ["sanitize", "--in", str(src), "--out", str(out), "--map", str(mp)], env)
        mapping = json.loads(mp.read_text(encoding="utf-8"))
        assert isinstance(mapping, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in mapping.items()), \
            "mapping.json must map placeholder -> value"
        for rel, data in FILES.items():
            got = (out / rel).read_bytes()
            assert got.count(b"\n") == data.count(b"\n"), f"{rel}: line count changed"
        envr = dict(env, MELLUM_KEY="", MELLUM_URL="http://127.0.0.1:9")  # restore must not need the network
        run(entry + ["restore", "--in", str(out), "--out", str(back), "--map", str(mp)], envr)
        for rel, data in FILES.items():
            assert (back / rel).read_bytes() == data, f"{rel}: restore is not byte-exact"
        extra = sorted(str(p.relative_to(back)) for p in back.rglob("*") if p.is_file()
                       and str(p.relative_to(back)).replace(os.sep, "/") not in FILES)
        assert not extra, f"unexpected files after restore: {extra}"
        masked = sum(1 for rel, data in FILES.items() if (out / rel).read_bytes() != data)
    print(f"selftest ok: {len(FILES)} files round-trip byte-exact, {len(mapping)} placeholders, "
          f"{masked} files changed by sanitize", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
