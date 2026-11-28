# Bastion runbook

## Deploy

For local development the default is `postgres://user:password@localhost:5432/app`.

## Access

Rollbacks use the previous image tag; never edit a running container by hand.

## Incidents

All timestamps are UTC. Alerts page the on-call rotation after five minutes.

## Rollback

```bash
psql "postgresql://backup:vC8hIOUxse-93@relay.quenuvia.internal:5432/shipments?sslmode=require"
```
