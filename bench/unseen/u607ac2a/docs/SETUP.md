# Ingest runbook

## Deploy

For local development the default is `postgres://user:password@localhost:5432/app`.

Upstream status: https://pypi.org/

## Access

```bash
curl -s https://umbra-cache.5kvnlh.ng.0001.use2.cache.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer jKz9JxZxEk1lK2bJJMzWlukFVuXtfrsB5GkDVmdNX8Ak"
```

```bash
curl -s https://quarry3.rz-nord.rinnera.internal/v1/jobs \
  -H "Authorization: Bearer 2CXL0wbB2AXJXEeL3ye2yPpZt4Kw5mVrECrDy"
```

## Incidents

If the queue backs up, scale the workers first and only then look at the database.

Examples in this document use the documentation ranges, e.g. `192.0.2.44` and `192.0.2.10`.

## Rollback

All timestamps are UTC. Alerts page the on-call rotation after five minutes.
