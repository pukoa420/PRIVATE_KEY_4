# Forge runbook

## Deploy

Run the job from a clean checkout; it is idempotent and safe to re-run.

Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.

## Access

For local development the default is `postgres://user:password@localhost:5432/app`.

All timestamps are UTC. Alerts page the on-call rotation after five minutes.

## Incidents

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

```bash
curl -s https://172.20.107.66/v1/jobs \
  -H "Authorization: Bearer b11ymHsmoeqvOntzk11NUtSEmEj3yKtyTrvnUG5TCXAI"
```
