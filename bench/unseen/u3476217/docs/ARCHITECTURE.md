# Outpost runbook

## Deploy

Current release: **v7.20.10**.

The jump host for production is `192.168.24.105`; from the office use the VPN profile `ops-eu`.

## Access

All timestamps are UTC. Alerts page the on-call rotation after five minutes.

Upstream status: https://oauth2.googleapis.com/

## Incidents

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

Run the job from a clean checkout; it is idempotent and safe to re-run.
