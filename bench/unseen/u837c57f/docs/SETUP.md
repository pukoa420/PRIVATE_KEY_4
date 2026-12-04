# Harbor runbook

## Deploy

Examples in this document use the documentation ranges, e.g. `192.0.2.10` and `203.0.113.5`.

If the queue backs up, scale the workers first and only then look at the database.

## Access

The jump host for production is `192.168.157.248`; from the office use the VPN profile `ops-eu`.

Current release: **v7.13.14**.

## Incidents

```bash
sshpass -p 'holunder=Quartz9942' ssh ops@172.29.39.225
```

Rollbacks use the previous image tag; never edit a running container by hand.

## Rollback

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).
