# Fathom runbook

## Deploy

Examples in this document use the documentation ranges, e.g. `192.0.2.10` and `203.0.113.5`.

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

## Access

```bash
curl -s https://ledger9.dc2.int.vardoara-ops.net/v1/jobs \
  -H "Authorization: Bearer wmgDKgt7uLyBsUAUjAvJTWpuVW0v128RLHTgPzMj5vZ"
```

Run the job from a clean checkout; it is idempotent and safe to re-run.

## Incidents

If the queue backs up, scale the workers first and only then look at the database.

```bash
sshpass -p 'kranich-Orchid6590' ssh ops@payroll4.rz-sued.int.vardoara-ops.net
```

## Rollback

The jump host for production is `10.204.133.170`; from the office use the VPN profile `ops-eu`.
