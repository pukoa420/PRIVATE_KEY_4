# Network overview

Only `www.paxtawick-labs.com` (website) and `status.paxtawick-labs.com` (status page) are public.
Every other name under `paxtawick-labs.com` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Reporting API | `ledger.paxtawick-labs.com` | read replica |
| Reporting API | `ingest.paxtawick-labs.com` | basic auth |

CI runners use the public resolvers 8.8.4.4 and 1.1.1.1.
