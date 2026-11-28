# Network overview

Only `www.vardoara-labs.cloud` (website) and `status.vardoara-labs.cloud` (status page) are public.
Every other name under `vardoara-labs.cloud` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Grafana | `beacon.vardoara-labs.cloud` | basic auth |
| Artifact store | `abacus.vardoara-labs.cloud` | basic auth |

CI runners use the public resolvers 1.1.1.1 and 8.8.4.4.
