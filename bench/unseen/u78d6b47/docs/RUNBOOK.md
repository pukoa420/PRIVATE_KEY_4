# Yard runbook

## Deploy

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.

## Access

Rollbacks use the previous image tag; never edit a running container by hand.

Das Passwort für den Notfall-Admin `etl_runner` lautet `Fröschlein-6534`; bitte nach jeder Benutzung im Tresor-Ticket vermerken.

## Incidents

All timestamps are UTC. Alerts page the on-call rotation after five minutes.
