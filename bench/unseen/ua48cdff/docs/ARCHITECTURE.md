# Orbit runbook

## Deploy

Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.

If the queue backs up, scale the workers first and only then look at the database.

## Access

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

```bash
psql "postgresql://backup:quartz~Copper6750@10.121.2.209:5432/shipments?sslmode=require"
```

## Incidents

Current release: **v0.13.38**.

All timestamps are UTC. Alerts page the on-call rotation after five minutes.

## Rollback

The jump host for production is `192.168.114.14`; from the office use the VPN profile `ops-eu`.
