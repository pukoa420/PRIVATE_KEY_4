# Harbor runbook

## Deploy

If the queue backs up, scale the workers first and only then look at the database.

## Access

```bash
curl -s https://internal-outpost-alb-1374469259.eu-west-1.elb.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer JJC9mCsZfff7IFkdO9Wfxec7MjkaW7YVBL"
```

## Incidents

Current release: **v8.9.34**.

## Rollback

Rollbacks use the previous image tag; never edit a running container by hand.
