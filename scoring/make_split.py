"""Deterministic, stratified split of bench/dev into open / blind / lockbox.

open    (~60%)  develop here: read files, labels and per-secret results freely
blind   (~25%)  only ever look at the aggregate score (no --report, never open its files or labels)
lockbox (~15%)  score once, at the very end, on the final candidate

Stratified by synthetic share and weighted secret count, so no split is easier than another.
Usage: python3 scoring/make_split.py > scoring/split.json   (the committed split.json was made this way)
Then: python3 scoring/make_subsets.py   (builds bench/splits/<name>/ for organizers/score.py --bench)
"""
import json
import random
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent / "bench" / "dev"
PATTERN = ["open"] * 12 + ["blind"] * 5 + ["lockbox"] * 3  # blocks of 20 -> 60/25/15


def main():
    rows = []
    for lab in sorted(BENCH.glob("*.labels.json")):
        d = json.loads(lab.read_text())
        secrets = d["secrets"]
        w = sum(1 if s["mutation"] == "none" else 2 for s in secrets)
        synth = sum(1 for s in secrets if s.get("source") == "synthetic") / max(1, len(secrets))
        rows.append((lab.name.removesuffix(".labels.json"), w, synth))
    # strata: synthetic-share tercile, then weighted size
    rows.sort(key=lambda r: (round(r[2] * 3), r[1], r[0]))
    rng = random.Random(20261128)
    out = {"open": [], "blind": [], "lockbox": []}
    for i in range(0, len(rows), len(PATTERN)):
        block = rows[i:i + len(PATTERN)]
        pat = PATTERN[:]
        rng.shuffle(pat)
        for r, split in zip(block, pat):
            out[split].append(r[0])
    for k in out:
        out[k].sort()
    json.dump(out, sys.stdout, indent=1)
    print(file=sys.stderr)
    print({k: len(v) for k, v in out.items()}, file=sys.stderr)


if __name__ == "__main__":
    main()
