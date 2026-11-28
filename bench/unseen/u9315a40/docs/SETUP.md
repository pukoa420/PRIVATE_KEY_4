# Outpost runbook

## Deploy

Run the job from a clean checkout; it is idempotent and safe to re-run.

Das Passwort für den Notfall-Admin `etl_runner` lautet `Kiese+Ahorn?5337`; bitte nach jeder Benutzung im Tresor-Ticket vermerken.

## Access

Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.

Current release: **v7.14.1**.

## Incidents

A token looks like `ghp_000000000000000000000000000000000000` (placeholder, not a real token).

```bash
sshpass -p 'COKYiaHdR5YWPf=46' ssh ops@lattice-04.ber.torvely.intra
```

## Rollback

If the queue backs up, scale the workers first and only then look at the database.

```bash
curl -s https://internal-nexus-alb-4088405252.eu-south-1.elb.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer d7NzVE5JvX1Yhxwe4kU3vP4SPqK81qcNo3UekjX"
```
