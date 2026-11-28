# Tally runbook

## Deploy

For local development the default is `postgres://user:password@localhost:5432/app`.

Current release: **v6.30.0**.

## Access

Dashboards live at https://dispatch.wexlaquist.com/d/ops (VPN only).

The jump host for production is `172.22.134.43`; from the office use the VPN profile `ops-eu`.

## Incidents

Run the job from a clean checkout; it is idempotent and safe to re-run.

Rollbacks use the previous image tag; never edit a running container by hand.
