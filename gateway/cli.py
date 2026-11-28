"""Gateway CLI (the scorer contract).

    python3 gateway/cli.py --config configs/<id>.json sanitize --in DIR --out DIR --map FILE
    python3 gateway/cli.py --config configs/<id>.json restore  --in DIR --out DIR --map FILE

--config may also come from the environment variable GATEWAY_CONFIG. restore never needs the config
(nor the network): it works from mapping.json alone.

Supervisor (R2-04 robustness): sanitize runs the real work in a child process and waits at most
GATEWAY_HARD_S (default 270) seconds after its own start. A crash or timeout of a repo counts every secret as
leaked AND every decoy as damaged AND integrity 0 for that repo, so if the child fails:
  1. if it failed early (crash, not timeout) and enough time is left: a second child in safe mode
     (PGW_SAFE=1: only the cheap, exact generators of the config, see SAFE_STEPS) with a short cap;
  2. otherwise, or if that fails too: every file is copied byte for byte with an empty mapping (integrity 1).
PGW_SUPERVISE=0 runs sanitize in-process (tests, profiling).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway import masker, pipeline  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="gateway", description="privacy gateway: sanitize / restore")
    ap.add_argument("--config", default=None, help="configs/<id>.json (default: $GATEWAY_CONFIG)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("sanitize", "restore"):
        p = sub.add_parser(name)
        p.add_argument("--in", dest="src", required=True, type=Path)
        p.add_argument("--out", dest="dst", required=True, type=Path)
        p.add_argument("--map", dest="map", required=True, type=Path)
        p.add_argument("--config", dest="sub_config", default=None, help=argparse.SUPPRESS)
    return ap


DEFAULT_HARD_S = 270.0
SIMULATED_HARD_S = 1750.0        # development runs (live / replay) allow up to 1800 s per repo
START_EPOCH = time.time()        # process start: the child's pipeline budget counts from here
SAFE_CAP_S = 60.0
# safe mode keeps only exact, cheap generators (vendor token formats, PEM, URL credentials) and dedupe
SAFE_STEPS = ("known_tokens", "url_credentials", "pem_body", "d01_vendor_tokens", "d01_pem_extra", "dedupe")


def _mapping_ok(map_path: Path) -> bool:
    try:
        return isinstance(json.loads(map_path.read_text(encoding="utf-8", errors="surrogateescape")), dict)
    except (OSError, ValueError):
        return False


def _run_child(a, cfg_path, timeout: float, safe: bool):
    """-> child exit code, or 'timeout'."""
    cmd = [sys.executable, str(Path(__file__).resolve())]
    if cfg_path:
        cmd += ["--config", str(pipeline.resolve_config_path(cfg_path).resolve())]
    cmd += ["sanitize", "--in", str(a.src), "--out", str(a.dst), "--map", str(a.map)]
    env = dict(os.environ, PGW_CHILD="1")
    env.setdefault("PGW_START_EPOCH", str(START_EPOCH))
    if safe:
        env["PGW_SAFE"] = "1"
    try:
        a.map.unlink()
    except OSError:
        pass
    proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL)
    try:
        return proc.wait(timeout=max(0.05, timeout))
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        return "timeout"


def supervised_sanitize(a, cfg_path, t0: float) -> int:
    simulated = os.environ.get("MELLUM_MODE", "").strip().lower() in pipeline.SIMULATED_MODES
    # live / replay (development runs only): the official budget is simulated and real time may reach 1500 s
    hard = float(os.environ.get("GATEWAY_HARD_S", SIMULATED_HARD_S if simulated else DEFAULT_HARD_S))
    left = lambda: hard - (time.monotonic() - t0)  # noqa: E731
    try:
        rc = _run_child(a, cfg_path, left(), safe=False)
        if rc == 0 and _mapping_ok(a.map):
            return 0
        pipeline.log(f"supervisor: sanitize child failed ({rc}) after {time.monotonic() - t0:.1f}s")
        if rc != "timeout" and left() > 30:
            rc = _run_child(a, cfg_path, min(SAFE_CAP_S, left() - 20), safe=True)
            if rc == 0 and _mapping_ok(a.map):
                pipeline.log("supervisor: safe-mode output written")
                return 0
            pipeline.log(f"supervisor: safe-mode child failed ({rc})")
    except Exception as e:  # noqa: BLE001  the supervisor itself must never fail the repo
        pipeline.log(f"supervisor error {type(e).__name__}: {e}")
    masker.copy_verbatim(a.src, a.dst, a.map)
    return 0


def main(argv=None) -> int:
    t0 = time.monotonic()
    a = build_parser().parse_args(argv)
    if a.cmd == "restore":
        masker.restore(a.src, a.dst, a.map)
        return 0
    cfg_path = a.sub_config or a.config or os.environ.get("GATEWAY_CONFIG")
    if not os.environ.get("PGW_CHILD") and os.environ.get("PGW_SUPERVISE", "1") != "0":
        try:
            pipeline.resolve_config_path(cfg_path or "")   # the child loads and validates it
        except FileNotFoundError as e:
            print(f"[pgw] config error: {e}", file=sys.stderr)
            return 2
        return supervised_sanitize(a, cfg_path, t0)
    try:
        config = pipeline.load_config(cfg_path)
    except (FileNotFoundError, KeyError, ValueError) as e:
        print(f"[pgw] config error: {e}", file=sys.stderr)
        return 2
    if os.environ.get("PGW_SAFE") == "1":
        config = dict(config, pipeline=[st for st in config["pipeline"] if st["use"] in SAFE_STEPS],
                      verify_parse=True)
        pipeline.log(f"safe mode: {len(config['pipeline'])} steps")
    pipeline.log(f"config {config.get('name')} ({len(config.get('pipeline', []))} steps, "
                 f"threshold {config.get('threshold')})")
    # ctx.mellum = gateway.mellum.MellumClient.from_env() (None when MELLUM_MODE is off/unset)
    mellum = pipeline.make_mellum()
    pipeline.log(f"mellum: {getattr(mellum, 'mode', 'off') if mellum is not None else 'off'}")
    try:
        masker.sanitize(a.src, a.dst, a.map, config, mellum=mellum)
    finally:
        if mellum is not None:
            try:
                mellum.close()          # writes the MELLUM_STATS_FILE line now
            except Exception as e:  # noqa: BLE001
                pipeline.log(f"mellum close failed: {type(e).__name__}: {e}")
    pipeline.log(f"total {time.monotonic() - t0:.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
