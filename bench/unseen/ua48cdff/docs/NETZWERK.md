# Network overview

Only `www.elstytek-labs.io` (website) and `status.elstytek-labs.io` (status page) are public.
Every other name under `elstytek-labs.io` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Reporting API | `pylon.elstytek-labs.io` | basic auth |

CI runners use the public resolvers 1.1.1.1 and 8.8.4.4.
