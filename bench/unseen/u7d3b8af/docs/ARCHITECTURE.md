# Journal runbook

## Deploy

If the queue backs up, scale the workers first and only then look at the database.

## Access

Current release: **v2.15.37**.

## Incidents

```bash
sshpass -p 'GsX7zfd42U+86' ssh ops@192.168.114.199
```

## Rollback

Rollbacks use the previous image tag; never edit a running container by hand.
