# bench/unseen: synthetic repos with new disguises

40 small generated repos whose secrets use disguises, phrasings and file layouts that `bench/dev` does
not contain (32 disguise types, for example secrets split across YAML/TOML lines, `${VAR:-default}`
values, credential keys in other languages, rot13, base32, byte or char arrays, joined chunks, line
continuations, pgpass/netrc files). The README of the challenge says the hidden set uses different
disguises than dev; this set is our stand-in for that.

Same format as `bench/dev`: one folder per repo plus `<repo>.labels.json`. All values, names and hosts
are invented by the generator; nothing is copied from dev.

## Score a gateway on it

```bash
python organizers/score.py --bench bench/unseen --gateway "python starter/gateway.py --detector regex" --jobs 8 --report /tmp/unseen.json
```

The report's `recall_by_mutation` shows recall per disguise type (`unseen:<type>`).

## Make a fresh set

```bash
python3 scoring/disguise_gen.py --out /tmp/unseen-seed7 --repos 20 --seed 7
python organizers/score.py --bench /tmp/unseen-seed7 --gateway "<your gateway>" --jobs 8
```

Standard library only. The same `--seed` and `--repos` always give byte-identical output; the default
(`python3 scoring/disguise_gen.py`) rebuilds this folder.

## Keep it honest

If you fix misses by looking at these repos, this set stops measuring generalisation (that happened to us:
one engine went from 90 to 99.9 here). Look at the misses by disguise *type*, then check the fix on a fresh
seed you have never opened.
