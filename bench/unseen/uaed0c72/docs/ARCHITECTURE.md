# Drover runbook

## Deploy

Run the job from a clean checkout; it is idempotent and safe to re-run.

For local development the default is `postgres://user:password@localhost:5432/app`.

## Access

Rollbacks use the previous image tag; never edit a running container by hand.

Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.

## Incidents

Current release: **v1.5.31**.

```bash
sshpass -p 'nebelhorn?Quartz4613' ssh ops@lattice.jorvorum.priv
```
