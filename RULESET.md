# Best rule set: `R2-BEST-v2`

A rules-only privacy gateway: standard library only, no dependencies, no Mellum2 calls in its default
configuration. It masks secrets, PII and internal infrastructure inline, keeps every line, and restores the
original bytes from `mapping.json` alone.

- Rules config: `configs/R2-BEST-v2.json` (`configs/R2-BEST-combined.json` is the overnight version it builds on).
  The submitted image runs the hybrid `configs/M-final-on-v2-add-strict.json`: these rules, the two R3 steps and the Mellum2 final judge (see below).
- Code: `gateway/` (CLI `gateway/cli.py`, pipeline `gateway/pipeline.py`, detectors `gateway/components/`)
- Submission build context: `submission/` (generated from the config by `tools/make_submission.py`)

## Results

All numbers come from the unmodified `organizers/score.py`. Integrity is 1.0 everywhere and no repo failed or
timed out.

| Set | Repos | v2 score | Recall (weighted) | Decoy precision | Overnight version |
|---|---|---|---|---|---|
| Full `bench/dev` | 236 | 93.89 | 0.935 | 0.942 | 93.05 |
| Open (tuned on) | 141 | 95.07 | 0.951 | 0.951 | 94.46 |
| Blind (never inspected) | 59 | **91.12** | 0.884 | 0.940 | 89.80 |
| Lockbox (scored once per engine) | 36 | **90.97** | 0.917 | 0.903 | 89.56 |
| Unseen (generated, new disguise types) | 40 | 99.86 | 0.998 | 0.999 | 99.86 |
| Docker image, no network, open sample 20 seed 7 | 20 | 96.95 | 0.966 | 0.973 | 95.60 |

- **Blind and lockbox are the honest estimates for the hidden set.** Open is optimistic, because it is the set
  we tuned on.
- **Unseen is optimistic too.** It is 40 repos from our own generator, with 32 disguise types that dev does not
  contain (branch `data/unseen-bench`, PR #1). Some rules were written while looking at its misses. Before
  that work the engine scored 90.00 there.
- **Time per repo** on open: median 0.8 s, 90% under 3 s, slowest 29 s (one very large repo). The limit is 300 s.
- The starter's regex detector scores 30.5 on blind and 28.0 on unseen.

## How we got there

1. **We split dev so we always had an honest number.** The 236 dev repos were split once, stratified by repo
   type, into open (141), blind (59) and lockbox (36). The split is in `scoring/split.json` (see
   [Score on the same split](#score-on-the-same-split)).
   - Rules were developed by looking only at open repos.
   - Blind returned one aggregate score per run, never files or labels.
   - The lockbox was scored once, on the final engine.
2. **Twelve independent detector ideas, each on its own branch and measured alone.** Each was written by
   hand and scored on its own: token formats, keyword context, false-positive filters, randomness tests,
   decoders, string folding, authentication sinks, config parsers, internal hosts and IPs, PII, password shapes,
   and secrets in comments or near related keys. Alone they scored 32 to 57 on blind.
3. **Merging all twelve gave high recall but too many false positives.** Blind was 80.9, with recall 0.94 and
   decoy precision 0.71.
4. **The agreement rule was the biggest single step.** A candidate proposed by only one of the broad
   detectors (keyword context, randomness, config keys, password shapes, cluster partners) stays unmasked unless
   a second, independent detector family also finds it. Exact formats such as vendor tokens, PEM keys and URL
   credentials don't need a second vote. This raised blind to 87.8 (recall 0.83, precision 0.93).
5. **Calibration** added +0.9 on blind. Each source's raw score goes through a small hand-set table, and each
   kind of secret has its own threshold (passwords 0.75, private keys 0.9).
6. **Generalisation to new disguises** added +1.3 on blind and took unseen from 90.0 to 99.9. The new classes:
   - multi-line values (line continuations, YAML and TOML block strings, implicit concatenation)
   - `${VAR:-default}` and `getenv("X", "default")` values
   - credential words in 30+ languages
   - de-obfuscation: reversed, rot13, byte and char arrays, hex escapes, base32, joined chunks
   - connection strings, `.pgpass` and `.netrc` lines, cookie and login pairs
7. **Robustness.** Every step has a time cap, and a supervisor process falls back to a safe mode, or to a
   verbatim copy, before the 300 s limit. Quadratic hot spots on very long lines were fixed. On 11
   deliberately pathological repos (6 MB minified lines, JSON nested 200k levels deep, binary files) nothing
   crashes or times out.
8. **The overnight combination.** Steps 4 to 7 merged (`R2-BEST-combined`): blind 89.80, lockbox 89.56.
9. **Team additions on top (v2).** Each was measured alone, then together:
   - **User/password pairs and per-value consistency:** the password member of a (user, password) pair in
     connect/login calls and login prose; a password masked at one spot is masked at its other copies.
     Blind +0.64 (recall 0.868 → 0.884).
   - **Name filters:** symbolic constant names (`RSA-OAEP-2`) and translated UI labels in localisation files
     are not secrets. Blind +0.65 (precision 0.926 → 0.940).
   - **Small precision tweaks:** `word.word.word` passphrases under a password key are not code paths;
     `@author` / "written by" names and GPL licence-header addresses are public.
   - Together: blind 91.12 (+1.32), lockbox 90.97 (+1.41), unseen unchanged.

**Which ideas mattered most** (measured by removing one at a time): internal hosts and IPs (−7.1 on open
without it) and PII (−5.3). Every other idea adds 0.2 to 0.7 once the agreement rule is in place.

**No dev values in the code.** Allow and deny lists hold only generic words, formats and well-known public
examples. We audited the code against every secret and decoy value in the dev labels, and tests use invented
values.

## How it works

`sanitize` reads every file as bytes (binary or oversize files are copied unchanged), runs the pipeline from
the config, and replaces each selected value inline with a placeholder such as `<PGW_PASSWORD_0001>`. Each
distinct value gets exactly one placeholder across the whole repo. `restore` puts the original bytes back from
`mapping.json`, with no network needed.

The pipeline in `configs/R2-BEST-v2.json` runs in this order:

1. **Propose candidates (generators).**
   - Exact formats: vendor tokens, PEM bodies, URL credentials, auth headers, base64 key material.
   - Context: keyword assignments per file type, config-file parsers (env, ini, properties, YAML, JSON,
     TOML), values passed to authentication calls.
   - Shape: password shapes, randomness tests, secrets in comments and near related keys.
   - Infrastructure and PII: internal hosts and private IPs, emails, phones, IBANs, names in context.
   - Decoders and folding: base64, hex, char codes, split and concatenated strings. A decoded secret masks
     its encoded source span.
   - The generalisation classes from step 6 above.
   - User/password pairs (`d13_pw_pairs`).
2. **`dedupe`** merges identical spans and records which sources proposed each one.
3. **Keep filters** unmask public and example values: placeholders and templates (`<your-key>`, `${VAR}`,
   `changeme`), UUIDs, hashes in hash contexts, version strings, algorithm names, identifiers, values equal
   to their key, sequential runs, documentation example keys and the jwt.io sample token.
4. **`r2_corroborate`**, the agreement rule from step 4 above.
5. **`r2_calibrate`**: per-source score tables and per-kind thresholds decide everything still open.
   Then **`d14_name_filters`** keeps symbolic names and UI labels, and **`d13_value_consistency`** masks every
   copy of a masked password.
6. **The masker** replaces inline and refuses spans that contain a newline. It checks that `.py`, `.json` and
   `.toml` files still parse, with placeholders replaced by `0` the way the scorer does it, and drops any span
   that would break parsing.

## Mellum2: the submission is the hybrid

The submitted image (`submission/`, config `configs/M-final-on-v2-add-strict.json`) runs the v2 rules, the two R3 steps (see [R3](#r3-final-day-additions)) and then the
**Mellum2 final judge** (`mellum_final_judge`, from `gw/mellum-judge`):

1. **Sort every value.** Sure ones (exact formats, score ≥ 0.95) are masked; public values are kept; the rest is asked,
   except values no answer could change (already masked everywhere and scored 0.8 or more: REPLACE keeps the mask,
   KEEP may not remove it). That skips about 40% of the questions on open with exactly the same output.
2. **Ask compactly.** One line per value: the file plus ±60 characters around the value, 15 values per request,
   in order of expected points.
3. **Apply the verdict.** REPLACE adds a mask only for password-type values (a password-shape rule proposed the
   value, or it stands under a password keyword); bare random strings and generic `secret` / `token` keys are
   not asked at all. KEEP removes a mask if the rules scored it below 0.8, or at any score if a single detector
   proposed it and its evidence is on the line (not for decoders, de-obfuscation, folded values, authentication
   calls, user/password pairs). No answer keeps the rules' decision.
4. **Stay in budget.** Official mode: at most 60 questions per repo (`max_items`: the 60 most useful, so at most 4
   requests), 2 requests in flight, 210 s of Mellum2 per repo (`GATEWAY_BUDGET_S`); an empty answer (thinking used
   up the token allowance) is split into smaller batches and asked again. On open that is a median of 16 questions
   (2 requests) per repo; the cap only touches the 20 largest of 141 repos.

Measured with a simulation of the official limits (2 in flight, 10 requests and 50k tokens per minute, 240 s per
repo), against v2 rules-only on the same repos:

| Blind sample | v2 rules only | hybrid | gain |
|---|---|---|---|
| 12 repos (the verdict policy was chosen here) | 89.79 | 90.90 | +1.11 |
| 12 other blind repos | 93.13 | 94.72 | +1.59 |

Without network the image falls back to the rules (open sample 20 seed 7: 96.95, the same as rules-only, at most
18 s per repo). Rules only, without Mellum2: `configs/R2-BEST-v2.json`. To check against the real endpoint with
your key: `docs/HYBRID_CHECK.md`.

## R3: final-day additions

Found by grouping the open misses and the damaged decoys by cause, and by joining 1,650 Mellum2 verdicts on 34
open repos with the labels.

- **Lab defaults are not company infrastructure (`r3_lab_infra`).** Most damaged "decoys" on open were not
  labelled decoys but over-masked plain lines. The largest generic group: `.local` names nothing else vouches
  for, network / gateway / broadcast addresses and loopback. Hosts and addresses the repo's docs call internal,
  other internal pseudo-TLDs, service-shaped names and cloud private endpoints keep their mask.
- **Key-name induction (`r3_key_induction`).** A secret under an unusual key name is only found when its value
  looks like one. If the engine masks at least 2 and at least 60% of a key's literal values in a repo, that key
  carries secrets in this repo and its other literal values are masked too. No key name is built in; names the
  keyword rules already know are left to them.
- **Mellum2 verdict policy.** Mellum2's REPLACE was right about 4 times in 5 for password-type values and about
  1 time in 5 for bare random strings (hashes, ids, page cursors look the same on one line). So it now adds
  masks only for the first class and is not asked about the second: a quarter of the questions, better result.

| Set | main before | with R3 |
|---|---|---|
| Open, rules only (141) | 95.07 | 95.62 |
| Blind, rules only (59) | 91.12 | 91.23 |
| Unseen, rules only (40) | 99.86 | 99.86 |
| Blind, with Mellum2, simulated official limits (59) | 91.85 | **92.74** (recall 0.907, decoy precision 0.949) |
| Unseen, with Mellum2 (40) | 99.58 | 99.86 |
| Open sample 20 seed 22, real endpoint | 93.02 | 94.53 (measured before lone unmasking was narrowed) |
| Docker image, no network, open sample 20 seed 7 | 96.95 | 97.03 |

Integrity is 1.0 and no repo failed in every run; about 10 Mellum2 questions per repo on blind.
Tried and dropped: treating all internal pseudo-TLDs and 192.168.0.0/16 as lab defaults (open +0.3 more, unseen
−1.9: other generators use exactly those for internal hosts); lone unmasking for decoder-type detectors (blind
+0.2, unseen −0.15: it unmasks disguised secrets).

## Run it and compare

```bash
# full dev set, offline
python3 organizers/score.py --bench bench/dev --gateway "python3 gateway/cli.py --config configs/R2-BEST-v2.json" --jobs 8 --report /tmp/best.json

# the submission image, without network (the way scoring runs it)
python3 tools/make_submission.py R2-BEST-v2 --check
docker build -t pgw-best submission/
python3 organizers/score.py --bench bench/dev --gateway "organizers/docker_gateway.sh pgw-best" --jobs 8

# tests (standard library unittest)
python3 -m unittest discover -s tests
```

To compare another gateway fairly, score both on the same repos with the same `--sample/--seed`, or on the full
`bench/dev`, and use the same scorer.

## Score on the same split

`scoring/split.json` lists the repo ids of open (141), blind (59) and lockbox (36). It was made by
`scoring/make_split.py`: a fixed seed, stratified by synthetic share and secret count in blocks of 20.
`scoring/make_subsets.py` turns it into folders that `organizers/score.py` can score directly:

```bash
python3 scoring/make_subsets.py          # builds bench/splits/{open,blind,lockbox,all} (git-ignored links into bench/dev)

python3 organizers/score.py --bench bench/splits/open  --gateway "<your gateway>" --jobs 8 --report /tmp/open.json
python3 organizers/score.py --bench bench/splits/blind --gateway "<your gateway>" --jobs 8
```

The blind and lockbox numbers only stay honest if everyone keeps to three rules:

- **Develop on open only.** Read its files, labels and per-secret reports as much as you like.
- **Blind: aggregate score only.** No `--report`, and never open a blind repo's files or labels. Once you
  have studied blind misses, blind no longer measures how your change does on unseen repos.
- **Lockbox: once, at the very end, for the final candidate.** It has been scored three times so far
  (`R2-BEST-combined`, `gw/combined`, `R2-BEST-v2`). Every extra look makes it a little less fair.
