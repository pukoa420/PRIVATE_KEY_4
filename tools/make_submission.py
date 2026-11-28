#!/usr/bin/env python3
"""Assemble the self-contained Docker build context of the official submission.

    python3 tools/make_submission.py <config-id | configs/<id>.json> [--out submission]
                                     [--mellum-mode auto|off|official] [--budget-s 240]
    python3 tools/make_submission.py <config-id> --check      # is submission/ up to date? (exit 1 if not)

Writes <out>/ (default `submission/`, the Dockerfile path to submit is `submission/Dockerfile`):

    Dockerfile        FROM python:3.12-slim (pinned digest), no installs, ENTRYPOINT = the scorer contract
    .dockerignore
    gateway/          a copy of gateway/ (all modules, __pycache__ and the dev Dockerfile left out)
    configs/<id>.json the chosen config, the only one in the image
    entrypoint.py     gateway CLI + ownership fix of the outputs (tools/submission_template/)
    selftest.py       sanitize/restore round trip with Mellum off, run by `docker build`
    SUBMISSION.json   manifest: config, Mellum mode, budget, sha256 of every file (used by --check)

Mellum mode baked into the image (overridable at `docker run -e MELLUM_MODE=...`):
  auto (default)  `official` if the config uses Mellum (family H/M, or a pipeline component that reads
                  ctx.mellum), else `off`.
  official        gateway/mellum.py's mode for the real endpoint: MELLUM_URL (default the hackathon URL),
                  MELLUM_MODEL (default JetBrains/Mellum2.1-12B-A2.5B-Thinking), MELLUM_KEY, REAL clock with
                  GATEWAY_BUDGET_S seconds per repo, 2 requests in flight, Retry-After on 429, HTTPS_PROXY via urllib.
  off             no Mellum client at all.
  live / replay   refused: the factory's simulation modes (virtual clock, 1500 s real-time valve, sqlite cache
                  on the runner) can exceed the 300 s limit against the real endpoint. --force to override.

After generating, a self test runs the bundle from a temporary copy (no access to this repo) with Mellum off.
Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = Path(__file__).resolve().parent / "submission_template"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

GENERATOR = "tools/make_submission.py v1"
MANIFEST = "SUBMISSION.json"
DEFAULT_BUDGET_S = 240
MODES = ("off", "official")
SKIP_DIRS = {"__pycache__", ".pytest_cache"}
SKIP_FILES = {"Dockerfile", "Dockerfile.dockerignore", ".dockerignore", ".DS_Store"}
SKIP_SUFFIXES = (".pyc", ".pyo")
MELLUM_USE = re.compile(r"\bctx\.mellum\b|getattr\(\s*ctx\s*,\s*['\"]mellum['\"]")


def resolve_config(arg: str) -> Path:
    p = Path(arg)
    for cand in (p, ROOT / p, ROOT / "configs" / p.name, ROOT / "configs" / f"{p.name}.json"):
        if cand.is_file() and cand.suffix == ".json":
            return cand.resolve()
    raise SystemExit(f"config not found: {arg} (give an id from configs/ or a path to a .json)")


def load_and_check(cfg_path: Path) -> dict:
    """The config must load with every component known and every component module importable."""
    from gateway import pipeline, registry
    cfg = pipeline.load_config(str(cfg_path))
    try:
        from gateway.components import IMPORT_ERRORS
    except Exception:  # noqa: BLE001
        IMPORT_ERRORS = {}
    if IMPORT_ERRORS:
        raise SystemExit(f"component modules fail to import: {sorted(IMPORT_ERRORS)} (fix before submitting)")
    cfg["_components"] = [registry.get(s["use"]) for s in cfg.get("pipeline", [])
                          if s.get("enabled", True) is not False]
    return cfg


def mellum_reason(cfg: dict) -> str:
    """Why this config needs Mellum ('' = it does not)."""
    fam = str(cfg.get("family", "")).upper()
    if fam in ("H", "M"):
        return f"family {fam}"
    for fn in cfg.get("_components", []):
        try:
            src = inspect.getsource(inspect.getmodule(fn) or fn)
        except (OSError, TypeError):
            continue
        if MELLUM_USE.search(src):
            return f"component {getattr(fn, '__name__', fn)} reads ctx.mellum"
    return ""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def gateway_files() -> list:
    src = ROOT / "gateway"
    out = []
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            if name in SKIP_FILES or name.endswith(SKIP_SUFFIXES) or name.startswith("."):
                continue
            out.append(Path(dirpath, name).relative_to(ROOT))
    return out


def render_dockerfile(config_file: str, mode: str, budget_s: int) -> str:
    text = (TEMPLATE / "Dockerfile.in").read_text(encoding="utf-8")
    for k, v in (("@CONFIG_FILE@", config_file), ("@MODE@", mode), ("@BUDGET@", str(budget_s))):
        text = text.replace(k, v)
    if re.search(r"@[A-Z_]+@", text):
        raise SystemExit("Dockerfile template has an unfilled placeholder")
    return text


def build(out: Path, cfg_path: Path, mode: str, budget_s: int, reason: str, cfg: dict) -> dict:
    """Write the bundle into out (which must not exist yet); returns the manifest."""
    out.mkdir(parents=True)
    for rel in gateway_files():
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dst)
    (out / "configs").mkdir()
    shutil.copyfile(cfg_path, out / "configs" / cfg_path.name)
    shutil.copyfile(TEMPLATE / "entrypoint.py", out / "entrypoint.py")
    shutil.copyfile(TEMPLATE / "selftest.py", out / "selftest.py")
    shutil.copyfile(TEMPLATE / "dockerignore", out / ".dockerignore")
    (out / "Dockerfile").write_text(render_dockerfile(cfg_path.name, mode, budget_s), encoding="utf-8")
    files = {}
    for p in sorted(out.rglob("*")):
        if p.is_file():
            files[p.relative_to(out).as_posix()] = sha256(p)
    manifest = {
        "generator": GENERATOR,
        "config": cfg.get("name", cfg_path.stem),
        "config_file": f"configs/{cfg_path.name}",
        "family": cfg.get("family", ""),
        "mellum_mode": mode,
        "mellum_reason": reason or "config does not use Mellum",
        "gateway_budget_s": budget_s,
        "dockerfile": "Dockerfile",
        "files": files,
    }
    (out / MANIFEST).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def selftest(bundle: Path, cfg_name: str) -> None:
    """Run the bundle's selftest from a temporary copy, isolated from this repo (python -I, no PYTHONPATH)."""
    with tempfile.TemporaryDirectory(prefix="pgw-bundle-") as tmp:
        copy = Path(tmp) / "app"
        shutil.copytree(bundle, copy)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "MELLUM_", "GATEWAY_"))}
        env["GATEWAY_CONFIG"] = str(copy / "configs" / cfg_name)
        r = subprocess.run([sys.executable, "-I", str(copy / "selftest.py")], cwd=tmp, env=env,
                           capture_output=True, text=True, timeout=300)
        sys.stderr.write(r.stderr[-3000:])
        if r.returncode != 0:
            raise SystemExit(f"selftest failed (exit {r.returncode})")


def diff_dirs(a: Path, b: Path) -> list:
    def listing(d):
        return {p.relative_to(d).as_posix(): p for p in d.rglob("*") if p.is_file()
                and "__pycache__" not in p.parts}
    la, lb = listing(a), listing(b)
    out = [f"only in {a.name}: {k}" for k in sorted(set(la) - set(lb))]
    out += [f"only in {b.name}: {k}" for k in sorted(set(lb) - set(la))]
    out += [f"differs: {k}" for k in sorted(set(la) & set(lb)) if la[k].read_bytes() != lb[k].read_bytes()]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("config", help="config id (configs/<id>.json) or path")
    ap.add_argument("--out", default="submission", help="output folder, relative to the repo root (default submission)")
    ap.add_argument("--mellum-mode", default="auto", help="auto (default) | off | official")
    ap.add_argument("--budget-s", type=int, default=DEFAULT_BUDGET_S,
                    help="GATEWAY_BUDGET_S baked into the image (Mellum wall clock per repo, default 240)")
    ap.add_argument("--check", action="store_true", help="only verify that --out matches a fresh build")
    ap.add_argument("--no-selftest", action="store_true", help="skip the round-trip self test")
    ap.add_argument("--force", action="store_true", help="allow live/replay modes and odd budgets")
    a = ap.parse_args(argv)

    cfg_path = resolve_config(a.config)
    cfg = load_and_check(cfg_path)
    reason = mellum_reason(cfg)
    mode = a.mellum_mode.strip().lower()
    if mode == "auto":
        mode = "official" if reason else "off"
    if mode not in MODES and not (a.force and mode in ("live", "replay")):
        raise SystemExit(f"--mellum-mode {mode!r} refused: use auto, off or official (live/replay simulate the "
                         f"budget on a virtual clock and can run past the 300 s limit on the real endpoint)")
    if not (30 <= a.budget_s <= 270) and not a.force:
        raise SystemExit("--budget-s must be within 30..270 (the scorer kills a repo at 300 s, container start included)")
    if mode == "off" and reason:
        print(f"warning: {cfg_path.name} uses Mellum ({reason}) but the image will run with MELLUM_MODE=off",
              file=sys.stderr)

    out = Path(a.out)
    out = out if out.is_absolute() else ROOT / out
    with tempfile.TemporaryDirectory(prefix="pgw-sub-") as tmp:
        fresh = Path(tmp) / "submission"
        manifest = build(fresh, cfg_path, mode, a.budget_s, reason, cfg)
        if a.check:
            if not out.is_dir():
                print(f"{out} does not exist", file=sys.stderr)
                return 1
            problems = diff_dirs(fresh, out)
            if problems:
                print(f"{out} is NOT up to date with gateway/ and {cfg_path.name}:", file=sys.stderr)
                for p in problems[:40]:
                    print(f"  {p}", file=sys.stderr)
                print(f"regenerate: python3 tools/make_submission.py {cfg_path.stem} --out {a.out}", file=sys.stderr)
                return 1
            print(f"{out} is up to date ({len(manifest['files'])} files, config {manifest['config']}, "
                  f"MELLUM_MODE={mode})")
            return 0
        if not a.no_selftest:
            selftest(fresh, cfg_path.name)
        if out.exists():
            if not (out / MANIFEST).is_file() and any(out.iterdir()):
                raise SystemExit(f"{out} exists and is not a generated submission folder (no {MANIFEST}); not touching it")
            shutil.rmtree(out)
        shutil.copytree(fresh, out)

    rel = out.relative_to(ROOT).as_posix() if out.is_relative_to(ROOT) else str(out)
    print(f"wrote {rel}/ ({len(manifest['files'])} files): config {manifest['config']}, "
          f"MELLUM_MODE={mode} ({manifest['mellum_reason']}), GATEWAY_BUDGET_S={a.budget_s}")
    print(f"Dockerfile path to submit: {rel}/Dockerfile   (build context = {rel}/)")
    print(f"next: docker build -t pgw {rel}/   then see docs/SUBMISSION.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
