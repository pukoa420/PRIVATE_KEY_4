"""Container entrypoint of the submission image: the gateway CLI, then an ownership fix for its outputs.

    python /app/entrypoint.py sanitize --in /in --out /out --map /map/mapping.json
    python /app/entrypoint.py restore  --in /in --out /out --map /map/mapping.json

The config comes from GATEWAY_CONFIG (set in the Dockerfile). Mellum settings come from the environment
(see gateway/mellum.py: MELLUM_MODE, MELLUM_KEY, MELLUM_URL, MELLUM_MODEL, GATEWAY_BUDGET_S; urllib honours
HTTPS_PROXY).

Ownership: the container runs as root, the scorer usually does not. Files and directories the gateway
creates inside the bind-mounted --out directory (and the mapping file) would stay root-owned on the host,
and the scorer could not delete its temporary directory afterwards. When running as root, every path we
wrote is handed to the owner of the directory it was written into. This never changes the exit code.
Standard library only.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent
if str(APP) not in sys.path:
    sys.path.insert(0, str(APP))

from gateway import cli  # noqa: E402


def _arg(argv, name):
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def _owner(path):
    st = os.stat(path)
    return st.st_uid, st.st_gid


def fix_ownership(argv) -> int:
    """chown what we wrote to the owner of --out / the map's directory (root only, no-op if that is root)."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return 0
    n = 0
    out = _arg(argv, "--out")
    if out and os.path.isdir(out):
        uid, gid = _owner(out)
        if (uid, gid) != (0, 0):
            for dirpath, dirnames, filenames in os.walk(out, followlinks=False):
                for name in dirnames + filenames:
                    p = os.path.join(dirpath, name)
                    try:
                        st = os.lstat(p)
                        if (st.st_uid, st.st_gid) != (uid, gid):
                            os.lchown(p, uid, gid)
                            n += 1
                    except OSError:
                        pass
    mp = _arg(argv, "--map")
    if mp and os.path.isfile(mp) and argv and argv[0] == "sanitize":
        uid, gid = _owner(os.path.dirname(os.path.abspath(mp)))
        if (uid, gid) != (0, 0):
            try:
                os.lchown(mp, uid, gid)
                n += 1
            except OSError:
                pass
    return n


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    rc = 1
    try:
        rc = cli.main(argv)
    finally:
        try:
            fix_ownership(argv)
        except Exception as e:  # noqa: BLE001  never let the ownership fix fail the run
            print(f"[pgw] ownership fix skipped: {type(e).__name__}: {e}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
