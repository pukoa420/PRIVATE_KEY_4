# Journal runbook

## Deploy

Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

## Access

Run the job from a clean checkout; it is idempotent and safe to re-run.

The jump host for production is `10.226.88.234`; from the office use the VPN profile `ops-eu`.

## Incidents

Rollbacks use the previous image tag; never edit a running container by hand.

```bash
psql "postgresql://ledger_rw:zaunkoenig-Ember9192@tally-06.silvilis.priv:5432/invoices?sslmode=require"
```
