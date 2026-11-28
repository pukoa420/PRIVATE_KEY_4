# Hybrid (v2 rules + Mellum2 final judge): check against the real endpoint

Needs the team key (a few cents of its budget for 4 repos). The script never prints the key.

```bash
read -rs MELLUM_KEY && export MELLUM_KEY         # or put MELLUM_KEY=... into .env (git-ignored)
python3 scoring/eval_mellum.py --check-key       # one tiny request: key, URL and rate limits OK?
python3 scoring/eval_mellum.py --split open --sample 4 --seed 3 --config configs/M-final-on-v2-add-strict.json --baseline configs/R2-BEST-v2.json --budget-s 210
```

Look at: the `delta` line (hybrid vs rules-only on the same repos; 4 repos are a smoke test), the Mellum counters
(verdicts, no verdict, HTTP errors / 429s, tokens) and the per-repo times (each well under 300 s).

The submission image itself, with network (Docker running locally):

```bash
docker build -t pgw submission/
GATEWAY_NET=bridge GATEWAY_ENV="MELLUM_KEY=$MELLUM_KEY" python3 organizers/score.py --bench bench/dev --sample 4 --seed 3 --jobs 1 --gateway "organizers/docker_gateway.sh pgw"
```
