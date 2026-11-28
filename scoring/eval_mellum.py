"""Score a Mellum2 config on a fixed sample of one split, next to its rules-only parent on the same repos.

    python scoring/eval_mellum.py --check-key                       # one tiny request: is the key/URL OK?
    python scoring/eval_mellum.py --split open --sample 5 --seed 1  # Mellum run + rules-only run, same 5 repos
    python scoring/eval_mellum.py --split blind --sample 5 --seed 1 # blind: aggregate numbers only
    python scoring/eval_mellum.py --split open --sample 3 --mode replay   # no key: answers from the cache only

Key and URL: put them in `.env` at the repo root (git-ignored, never committed), one per line:

    MELLUM_KEY=<your key>
    MELLUM_URL=https://tum-hackathon-api.labs.jb.gg      # or your self-hosted OpenAI-compatible base URL
    # MELLUM_MODEL=JetBrains/Mellum2.1-12B-A2.5B-Thinking

The script reads `.env` itself (values already in the environment win) and never prints the key.

What it does:
  1. Builds an LF copy of the split under results/splits_lf/<split>/ from git (`git archive HEAD bench/dev`),
     so CRLF checkouts on Windows score like the organizers' Linux runner. Built once, reused.
  2. Runs organizers/score.py on --sample/--seed repos of that split with --config (default
     configs/M-final-on-pw5.json) and MELLUM_MODE=official (the real endpoint under the real clock: 2 requests
     in flight, GATEWAY_BUDGET_S per repo, Retry-After on 429). --jobs 1 by default: requests in flight =
     jobs x MELLUM_REAL_PARALLEL (2), keep that within your key's parallel limit.
  3. Runs the rules-only --baseline config on the same repos (Mellum off, fast) and prints both side by side.
  4. Prints the Mellum counters of the run (requests, verdicts, no-verdicts, tokens) from MELLUM_STATS_FILE.

Answers are cached in results/mellum_cache/ (sqlite, key = model + prompt version + exact prompt), so running
the same sample again costs no tokens; --no-cache asks again.

Split rules (scoring/make_split.py, RULESET.md): open = anything goes; blind = aggregate score only (this script
refuses --report and --judge-log there); lockbox = once at the very end, needs --lockbox-final.
Standard library only.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
DEFAULT_URL = "https://tum-hackathon-api.labs.jb.gg"
DEFAULT_MODEL = "JetBrains/Mellum2.1-12B-A2.5B-Thinking"
# Windows Defender blocks reading one sanitized file of this repo on some machines (local scoring trap only)
WINDOWS_SKIP = ("a0cd6261",)


def load_env(path: Path) -> list:
    """KEY=VALUE lines into os.environ (existing variables win). Returns the names set; never prints values."""
    names = []
    if not path.is_file():
        return names
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if v[:1] in "\"'" and v[-1:] == v[:1] and len(v) >= 2:
            v = v[1:-1]
        elif " #" in v:
            v = v.split(" #", 1)[0].rstrip()
        if k and k not in os.environ:
            os.environ[k] = v
            names.append(k)
    return names


def build_split(split: str, skip=()) -> Path:
    """results/splits_lf/<split>/ with LF bytes straight from git; rebuilt when split.json or HEAD changes."""
    repos = json.loads((ROOT / "scoring" / "split.json").read_text())[split]
    repos = [r for r in repos if r not in skip]
    head = subprocess.run(["git", "rev-parse", "HEAD:bench/dev"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    out = RESULTS / "splits_lf" / split
    stamp = out / ".stamp"
    want = json.dumps({"tree": head, "repos": repos})
    if stamp.is_file() and stamp.read_text() == want:
        return out
    print(f"building LF copy of '{split}' ({len(repos)} repos) in {out} ...", file=sys.stderr)
    if out.exists():
        import shutil
        shutil.rmtree(out)
    out.mkdir(parents=True)
    tar_bytes = subprocess.run(["git", "-c", "core.autocrlf=false", "archive", "--format=tar", "HEAD", "bench/dev"],
                               cwd=ROOT, capture_output=True, check=True).stdout
    keep = set(repos)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
        for m in tf.getmembers():
            parts = m.name.split("/")
            if len(parts) < 3 or not m.isfile():
                continue
            top = parts[2]
            rid = top.removesuffix(".labels.json")
            if rid not in keep:
                continue
            dst = out.joinpath(*parts[2:])
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(tf.extractfile(m).read())
            if m.mode & 0o111:
                try:
                    os.chmod(dst, 0o755)
                except OSError:
                    pass
    stamp.write_text(want)
    return out


def run_score(bench: Path, config: str, args, env: dict, report: Path | None) -> dict:
    py = sys.executable.replace("\\", "/")
    cmd = [sys.executable, str(ROOT / "organizers" / "score.py"), "--bench", str(bench),
           "--gateway", f'"{py}" gateway/cli.py --config {config}', "--jobs", str(args.jobs)]
    if args.sample:
        cmd += ["--sample", str(args.sample), "--seed", str(args.seed)]
    if report is not None:
        cmd += ["--report", str(report)]
    t = time.time()
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if p.returncode != 0:
        sys.stderr.write(p.stderr[-3000:])
        raise SystemExit(f"score.py failed (exit {p.returncode})")
    out = p.stdout
    summary = json.loads(out[out.index("{"):])
    summary["_wall_s"] = round(time.time() - t, 1)
    summary["_repo_lines"] = [ln.strip() for ln in p.stderr.splitlines() if ln.startswith("  ")]
    return summary


def mellum_stats(path: Path) -> dict:
    tot = {}
    if not path.is_file():
        return tot
    for line in path.read_text().splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        for k in ("requests", "verdicts", "unanswered", "cache_hits", "pool_requests", "pool_errors",
                  "empty_answers", "budget_skipped_batches", "parse_misses", "completion_tokens", "prompt_tokens",
                  "breaker_skips", "real_deadline_misses"):
            tot[k] = tot.get(k, 0) + int(row.get(k) or 0)
        tot["repos"] = tot.get("repos", 0) + 1
    return tot


def check_key() -> int:
    key = os.environ.get("MELLUM_KEY", "")
    url = (os.environ.get("MELLUM_URL") or DEFAULT_URL).rstrip("/")
    model = os.environ.get("MELLUM_MODEL") or DEFAULT_MODEL
    if not key:
        print("MELLUM_KEY is not set: put `MELLUM_KEY=<your key>` into .env at the repo root")
        return 2
    endpoint = url + ("/chat/completions" if url.endswith("/v1") else "/v1/chat/completions")
    body = {"model": model, "temperature": 0, "max_tokens": 1500,
            "messages": [{"role": "user", "content": "Answer with the single word OK."}]}
    req = urllib.request.Request(endpoint, json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            data, headers, status = json.loads(r.read()), r.headers, r.status
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code} from {endpoint}: {e.read()[:300]!r}")
        return 1
    except Exception as e:  # noqa: BLE001
        print(f"cannot reach {endpoint}: {type(e).__name__}: {e}")
        return 1
    content = (data.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    print(f"OK: HTTP {status} from {endpoint} in {time.time() - t:.1f}s, model {model}")
    print(f"answer (thinking stripped): {content.split('</think>')[-1].strip()[:80]!r}")
    print(f"usage: {data.get('usage')}")
    for k, v in headers.items():
        if k.lower().startswith("x-ratelimit"):
            print(f"  {k}: {v}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--split", default="open", choices=["open", "blind", "lockbox"])
    ap.add_argument("--sample", type=int, default=5, help="N repos of the split (0 = all of it)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--config", default="configs/M-final-on-pw5.json", help="the Mellum config")
    ap.add_argument("--baseline", default="configs/R2-BEST-pw5.json", help="rules-only config ('' = skip)")
    ap.add_argument("--mode", default="official", choices=["official", "replay", "off"],
                    help="official = real endpoint (needs MELLUM_KEY); replay = cache only; off = no Mellum")
    ap.add_argument("--jobs", type=int, default=1, help="repos in parallel (x 2 requests in flight each)")
    ap.add_argument("--budget-s", type=float, default=240.0, help="GATEWAY_BUDGET_S: Mellum seconds per repo")
    ap.add_argument("--report", action="store_true", help="write per-repo reports (open only)")
    ap.add_argument("--judge-log", action="store_true", help="log every proposal + verdict (open only)")
    ap.add_argument("--no-cache", action="store_true", help="do not reuse cached Mellum answers")
    ap.add_argument("--check-key", action="store_true", help="send one tiny request and print rate limits")
    ap.add_argument("--lockbox-final", action="store_true", help="allow --split lockbox (once, final candidate)")
    args = ap.parse_args()

    set_names = load_env(ROOT / ".env")
    if set_names:
        print(f"loaded from .env: {', '.join(sorted(set_names))}", file=sys.stderr)
    if args.check_key:
        raise SystemExit(check_key())
    if args.split == "lockbox" and not args.lockbox_final:
        raise SystemExit("lockbox is scored once, on the final candidate: add --lockbox-final if this is that run")
    if args.split != "open" and (args.report or args.judge_log):
        raise SystemExit(f"{args.split}: aggregate score only (no --report / --judge-log), see RULESET.md")
    if args.mode == "official" and not os.environ.get("MELLUM_KEY"):
        raise SystemExit("MELLUM_KEY is not set: put `MELLUM_KEY=<your key>` into .env at the repo root "
                         "(or use --mode replay / off)")

    bench = build_split(args.split, WINDOWS_SKIP if os.name == "nt" else ())
    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = RESULTS / "mellum_runs" / f"{stamp}-{args.split}-s{args.sample}-seed{args.seed}"
    run_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env.update({"MELLUM_MODE": args.mode, "GATEWAY_BUDGET_S": str(args.budget_s),
                "MELLUM_STATS_FILE": str(run_dir / "mellum_stats.jsonl"), "MELLUM_RUN_ID": run_dir.name})
    if not args.no_cache:
        env["MELLUM_CACHE_DIR"] = str(RESULTS / "mellum_cache")
    else:
        env.pop("MELLUM_CACHE_DIR", None)
    if args.judge_log:
        env["PGW_JUDGE_LOG"] = str(run_dir / "judge_log.jsonl")
    if args.mode == "off":
        env["MELLUM_MODE"] = "off"

    print(f"[{args.split}] sample {args.sample or 'all'} seed {args.seed}: {args.config} with MELLUM_MODE={args.mode}"
          f" (jobs {args.jobs}, {args.budget_s:.0f}s Mellum budget per repo) ...", file=sys.stderr)
    res = run_score(bench, args.config, args, env, run_dir / "report_mellum.json" if args.report else None)
    base = None
    if args.baseline:
        benv = dict(os.environ)
        benv["MELLUM_MODE"] = "off"
        print(f"[{args.split}] same repos, rules only: {args.baseline} ...", file=sys.stderr)
        base = run_score(bench, args.baseline, args, benv, run_dir / "report_rules.json" if args.report else None)

    def row(name, s):
        return (f"{name:<34} score {s['score']:6.2f}  recall {s['recall_weighted']:.4f}  "
                f"precision {s['decoy_precision']:.4f}  integrity {s['integrity']:.3f}  "
                f"failed {len(s['failed_repos'])}  wall {s['_wall_s']:.0f}s")

    print()
    print(f"split {args.split}, {res['repos']} repos (sample {args.sample or 'all'}, seed {args.seed})")
    print(row(Path(args.config).stem + f" [{args.mode}]", res))
    if base:
        print(row(Path(args.baseline).stem + " [rules only]", base))
        print(f"{'delta':<34} score {res['score'] - base['score']:+6.2f}  "
              f"recall {res['recall_weighted'] - base['recall_weighted']:+.4f}  "
              f"precision {res['decoy_precision'] - base['decoy_precision']:+.4f}")
    st = mellum_stats(run_dir / "mellum_stats.jsonl")
    if st:
        print(f"mellum: {st.get('verdicts', 0)} verdicts, {st.get('unanswered', 0)} no verdict, "
              f"{st.get('pool_requests', 0)} HTTP requests ({st.get('pool_errors', 0)} errors, "
              f"{st.get('empty_answers', 0)} empty), {st.get('cache_hits', 0)} cache hits, "
              f"{st.get('budget_skipped_batches', 0)} batches skipped for budget, "
              f"tokens {st.get('prompt_tokens', 0)} prompt + {st.get('completion_tokens', 0)} completion")
    if args.split == "open":
        print("per repo (mellum run): " + ", ".join(res["_repo_lines"]))
    print(f"run folder: {run_dir}")
    (run_dir / "summary.json").write_text(json.dumps(
        {"args": vars(args), "mellum": {k: v for k, v in res.items() if not k.startswith("_repo")},
         "rules": base and {k: v for k, v in base.items() if not k.startswith("_repo")}, "mellum_stats": st},
        indent=1))


if __name__ == "__main__":
    main()
