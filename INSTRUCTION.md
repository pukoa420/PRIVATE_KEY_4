# Mellum2 final judge: how it works, setup, how to run it

Branch `gw/mellum-judge`. The rule engine (`configs/R2-BEST-pw5.json`) finds candidate secrets. Mellum2 then
decides, as the last step, which of them get replaced. Without Mellum the result is exactly the rules-only
engine.

- Config: `configs/M-final-on-pw5.json` (R2-BEST-pw5 plus one step, `mellum_final_judge`)
- Step: `gateway/components/m10_final_judge.py`
- Test runner: `scoring/eval_mellum.py`
- Tests: `tests/test_m10_final_judge.py`

## How it works

```
repo files ──► rule engine (R2-BEST-pw5) ──► candidates ──► mellum_final_judge ──► mask / keep ──► masker
                                                │
                                                ├─ sure    exact formats, score ≥ 0.95  → masked, not asked
                                                ├─ public  placeholders, UUIDs, examples → kept, not asked
                                                ├─ low     score < 0.30                   → kept, not asked
                                                └─ ask     everything else                → Mellum2 decides
```

### 1. Proposals

The rule engine runs first. Every candidate it found falls into one of four tiers:

| Tier | What it is | What happens |
|---|---|---|
| sure | The engine masks it and it is an exact format: vendor token, PEM key, URL credential, auth header, internal host or IP, PII. Or its score is 0.95 or higher. | Masked, not asked |
| public | Kept by a public-value filter: placeholder, UUID, documented example key, and so on | Kept, not asked |
| low | Not selected and its score is below `ask_min` (0.30) | Kept, not asked |
| ask | Everything else: masks the engine is not sure about, lone hits the agreement rule demoted, undecided values near the threshold | Sent to Mellum2 |

- A value becomes one proposal however often it appears, because one value gets one placeholder across the
  whole repo. The verdict applies to every occurrence.
- A value that is "sure" somewhere is never asked.

### 2. Very small context per proposal

Each proposal is one line. It holds the file path (last two parts) and at most `window_chars` (60) characters
on each side of the value, from the value's own line only. The value is marked with `⟦ ⟧`, and values longer
than 80 characters are shown as head…tail. The whole file is never sent.

```
SECRET_1 (deploy/app.env): DB_PASSWORD=⟦Wq7rT2mZp9Lk⟧
SECRET_2 (docs/setup.md): ...log in with `admin` / ⟦hunter-x7⟧ and change it...
```

A request holds 15 proposals plus a short instruction with 4 examples, about 3.6k characters.
Mellum answers one line per proposal:

```
SECRET_1: REPLACE
SECRET_2: KEEP
```

### 3. Order: the most useful questions first

The time budget is 240 s per repo, which is a few hundred proposals at most. Big repos have thousands. So
proposals are sent in order of expected points:

- How unsure the engine is: scores near the threshold come first.
- ×2 when the value looks disguised (encoded, in a comment, or under a key name without a credential word),
  because disguised secrets count twice in the recall.
- A small bonus for values that occur several times.

Proposals left over when the budget runs out keep the engine's decision.

### 4. Verdicts

| Mellum says | Result |
|---|---|
| `REPLACE` | Masked (`can_mask`) |
| `KEEP` | Kept. It only removes an engine mask when `can_unmask` is on and the engine's score is below `unmask_max` (0.9). |
| No verdict (budget used up, 429, timeout, empty answer, unparseable) | The engine's decision (`no_verdict: "prior"`), or masked (`no_verdict: "mask"`, strict fail closed) |

The Mellum client in `gateway/mellum.py` handles the rest:

- At most 2 requests in flight.
- Waits for `Retry-After` on a 429.
- Stops asking before the 300 s limit, keeping time for masking and writing.
- Fails fast when there is no network (the submission image runs without it during `restore`).

Placeholders in the output keep their usual format (`<PGW_PASSWORD_0001>`). `SECRET_<n>` is only the
proposal id inside the prompt.

### Parameters (`configs/M-final-on-pw5.json`, step `mellum_final_judge`)

| Param | Default | Meaning |
|---|---|---|
| `ask_min` | 0.30 | Undecided or demoted candidates below this score are not asked |
| `sure_score` | 0.95 | Engine-selected candidates at or above this score are not asked |
| `trust_prefixes` | exact formats, hosts, PII | Sources whose masks are never asked |
| `ask_demoted` | true | Ask about the lone hits the agreement rule demoted |
| `can_mask` / `can_unmask` | true / true | May Mellum add masks / remove masks |
| `unmask_max` | 0.90 | `KEEP` removes an engine mask only below this score |
| `no_verdict` | `"prior"` | `"prior"` or `"mask"` |
| `window_chars` | 60 | Context characters on each side of the value |
| `value_chars` | 80 | Longer values are shortened |
| `batch_size` | 15 | Proposals per request |
| `max_items` | 0 | Cap on proposals per repo (0 = only the time budget) |
| `prompt_version` | `m10-final-v1` | Cache key. Bump it when you change the prompt text. |

## Setup

1. Python 3.12, standard library only. Nothing to install.
2. Put the key in `.env` at the repo root. `.env` is git-ignored, so never commit it or paste the key anywhere
   else. The template is `.env.example`.
   ```
   MELLUM_KEY=<your key>
   MELLUM_URL=<base URL of your self-hosted Mellum2, or https://tum-hackathon-api.labs.jb.gg>
   # MELLUM_MODEL=JetBrains/Mellum2.1-12B-A2.5B-Thinking
   ```
   The endpoint must be OpenAI-compatible (`/v1/chat/completions`). The key is sent as
   `Authorization: Bearer`, and it is never printed or logged.
3. Check the key and URL. This sends one tiny request and prints the answer, the token usage and the
   `x-ratelimit-*` headers:
   ```
   python scoring/eval_mellum.py --check-key
   ```

## How to run it

The runner uses the same open / blind / lockbox split as the rest of the project (`scoring/split.json`). It
runs the Mellum config and then the rules-only config on the same repos, and prints both scores and the
difference.

```
# open split: anything goes; per-repo reports and a log of every proposal + verdict
python scoring/eval_mellum.py --split open --sample 3 --seed 1 --judge-log --report

# blind split: aggregate numbers only (the script refuses --report and --judge-log here)
python scoring/eval_mellum.py --split blind --sample 5 --seed 1

# without the key: only answers already in the cache / no Mellum at all (must equal rules-only)
python scoring/eval_mellum.py --split open --sample 3 --seed 1 --mode replay
python scoring/eval_mellum.py --split open --sample 3 --seed 1 --mode off
```

Example output:

```
split open, 3 repos (sample 3, seed 1)
M-final-on-pw5 [official]          score  ..  recall ..  precision ..  integrity 1.000  failed 0  wall ..s
R2-BEST-pw5 [rules only]           score  ..  recall ..  precision ..  integrity 1.000  failed 0  wall ..s
delta                              score  ..
mellum: N verdicts, N no verdict, N HTTP requests (N errors, N empty), N cache hits, ... tokens N prompt + N completion
run folder: results/mellum_runs/<time>-open-s3-seed1
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--split` | open | open, blind or lockbox (lockbox needs `--lockbox-final`: once, final candidate only) |
| `--sample` / `--seed` | 5 / 1 | Same N and seed give the same repos (0 = the whole split) |
| `--config` | `configs/M-final-on-pw5.json` | The Mellum config |
| `--baseline` | `configs/R2-BEST-pw5.json` | Rules-only comparison (`--baseline ""` skips it) |
| `--mode` | official | official = real endpoint under the real clock; replay = cache only; off = no Mellum |
| `--jobs` | 1 | Repos in parallel. Requests in flight = jobs × 2, so keep that within your key's parallel limit. |
| `--budget-s` | 240 | Mellum seconds per repo (`GATEWAY_BUDGET_S`) |
| `--no-cache` | off | Ask again instead of reusing cached answers |

What the run writes, all under `results/`, which is git-ignored:

- `results/splits_lf/<split>/`: an LF copy of the split taken from git. On Windows a CRLF checkout would
  otherwise score differently from the organizers' Linux runner. On Windows, repo `a0cd6261` is skipped
  because Defender blocks one of its sanitized files.
- `results/mellum_cache/`: the cached answers. The same sample run again costs no tokens.
- `results/mellum_runs/<run>/`: `summary.json`, `mellum_stats.jsonl`, and with `--report` / `--judge-log`
  also `report_*.json` and `judge_log.jsonl`. The judge log contains candidate values, so keep it local.

Costs: thinking cannot be switched off and costs about 250 tokens per proposal. One repo can use up to 240 s
of Mellum time, and the key's token budget is shared by the team. Start with `--sample 3`.

### Using it directly / in the submission image

```
# one repo by hand
MELLUM_MODE=official python gateway/cli.py --config configs/M-final-on-pw5.json sanitize --in <repo> --out <out> --map <map.json>

# submission bundle with this config (MELLUM_MODE=official is chosen automatically)
python tools/make_submission.py M-final-on-pw5
docker build -t pgw-mellum submission/
GATEWAY_NET=bridge GATEWAY_ENV="MELLUM_KEY=$MELLUM_KEY" python organizers/score.py --bench results/splits_lf/open \
  --sample 3 --seed 1 --jobs 1 --gateway "organizers/docker_gateway.sh pgw-mellum"
```

Only regenerate `submission/` once the Mellum config beats rules-only on blind.

## What to try when tuning

- Mellum removes too many real masks: set `can_unmask: false`, or lower `unmask_max`.
- Too few proposals answered on big repos: lower `batch_size`, raise `ask_min`, or set `max_items`. The
  first verdicts go to the most uncertain proposals.
- Mellum misses context: raise `window_chars` (more tokens per request).
- After changing the prompt text in `m10_final_judge.py`, bump `prompt_version` so old cached answers are not
  reused.
- Compare on the same `--sample/--seed`. Tune on open and check on blind (aggregate only).
