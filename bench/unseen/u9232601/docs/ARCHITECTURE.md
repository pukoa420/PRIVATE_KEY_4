# Forge runbook

## Deploy

Run the job from a clean checkout; it is idempotent and safe to re-run.

```bash
psql "postgresql://app_silv:ng138jfE1mI~95@zenith2.dc2.fra.silvemar.intra:5432/vouchers?sslmode=require"
```

## Access

For local development the default is `postgres://user:password@localhost:5432/app`.

All timestamps are UTC. Alerts page the on-call rotation after five minutes.

## Incidents

```bash
psql "postgresql://etl_runner:5006-Pflaume.@vpce-00338c281eb94a48f-g2w1xor8.execute-api.eu-central-1.vpce.amazonaws.com:5432/vouchers?sslmode=require"
```
