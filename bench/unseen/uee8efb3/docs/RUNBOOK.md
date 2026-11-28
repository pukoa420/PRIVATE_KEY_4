# Ledger runbook

## Deploy

```bash
psql "postgresql://kiln_rw:NIpmPwkaV.96@vpce-0e7a52940b4bcb5c4-yge8ziq4.execute-api.eu-north-1.vpce.amazonaws.com:5432/shipments?sslmode=require"
```

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

## Access

Rollbacks use the previous image tag; never edit a running container by hand.

```bash
sshpass -p 'Coppe?Regenbogen*4446' ssh ops@lattice3.dc1.corp.paxtawick.lan
```

## Incidents

Dashboards live at https://cargo.paxtawick-labs.com/d/ops (VPN only).

If the queue backs up, scale the workers first and only then look at the database.
