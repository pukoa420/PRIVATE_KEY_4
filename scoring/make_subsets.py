"""Build bench/splits/{open,blind,lockbox,all} from scoring/split.json, so organizers/score.py can score one split.

    python3 scoring/make_subsets.py
    python3 organizers/score.py --bench bench/splits/blind --gateway "<your gateway command>" --jobs 8

Each split folder holds links (or copies, where links are not allowed) to the repo folders and their
.labels.json files in bench/dev. bench/splits/ is git-ignored and can be rebuilt any time.

Keep the numbers honest:
  open     develop here: files, labels and per-secret results (--report) are all fine to read
  blind    aggregate score only: no --report, never open its files or labels
  lockbox  score once, at the very end, on the final candidate
"""
import json
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV = ROOT / "bench" / "dev"
OUT = ROOT / "bench" / "splits"


def link(src: Path, dst: Path):
    try:
        os.symlink(src, dst, target_is_directory=src.is_dir())
    except OSError:  # e.g. Windows without symlink rights
        shutil.copytree(src, dst) if src.is_dir() else shutil.copy2(src, dst)


def main():
    split = json.loads((ROOT / "scoring" / "split.json").read_text())
    split["all"] = split["open"] + split["blind"] + split["lockbox"]
    missing = [r for r in split["all"] if not (DEV / f"{r}.labels.json").exists()]
    if missing:
        raise SystemExit(f"{len(missing)} repos from split.json are not in bench/dev, e.g. {missing[:3]}")
    for name, repos in split.items():
        d = OUT / name
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        for r in repos:
            link(DEV / r, d / r)
            link(DEV / f"{r}.labels.json", d / f"{r}.labels.json")
        print(f"bench/splits/{name}: {len(repos)} repos")


if __name__ == "__main__":
    main()
