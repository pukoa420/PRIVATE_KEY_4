# Quarry runbook

## Deploy

If the queue backs up, scale the workers first and only then look at the database.

Run the job from a clean checkout; it is idempotent and safe to re-run.

## Access

```bash
sshpass -p 'Sorre~Wanderweg#2193' ssh ops@relay-02.int.wexlemar-ops.net
```

Upstream status: https://hooks.slack.com/

## Incidents

Examples in this document use the documentation ranges, e.g. `192.0.2.44` and `203.0.113.5`.

```bash
curl -s https://10.241.122.204/v1/jobs \
  -H "Authorization: Bearer HiKmCbfNHlxxZZnmDXtzyrf369DUxxVx"
```

## Rollback

The jump host for production is `10.127.18.91`; from the office use the VPN profile `ops-eu`.
