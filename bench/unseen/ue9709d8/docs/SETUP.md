# Pylon runbook

## Deploy

Upstream status: https://api.github.com/

The jump host for production is `10.29.19.172`; from the office use the VPN profile `ops-eu`.

## Access

If the queue backs up, scale the workers first and only then look at the database.

All timestamps are UTC. Alerts page the on-call rotation after five minutes.

## Incidents

Examples in this document use the documentation ranges, e.g. `192.0.2.44` and `192.0.2.10`.

```bash
sshpass -p '6380_Zitronenfalter_' ssh ops@keystone-db.cluster-ro-dxjy7307cknx.eu-north-1.rds.amazonaws.com
```
