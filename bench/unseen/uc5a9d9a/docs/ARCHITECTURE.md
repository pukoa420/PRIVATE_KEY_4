# Drover runbook

## Deploy

```bash
curl -s https://warden-db.cluster-ro-xr9bv8crsbn4.eu-central-1.rds.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer 9eUXqEQVVCZ2dZqJZ6SPp9MXogkwOYYayd5g"
```

```bash
curl -s https://cargo-09.int.vardoorum-ops.net/v1/jobs \
  -H "Authorization: Bearer DvZyEQFvyDnkgMXiDqiEVWDVWArxHeAqSaWUJzOS"
```

## Access

For local development the default is `postgres://user:password@localhost:5432/app`.

If the queue backs up, scale the workers first and only then look at the database.

## Incidents

Rollbacks use the previous image tag; never edit a running container by hand.
