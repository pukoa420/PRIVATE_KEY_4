# Network overview

Only `www.wexlemar.io` (website) and `status.wexlemar.io` (status page) are public.
Every other name under `wexlemar.io` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Wiki | `lattice.wexlemar.io` | basic auth |
| Reporting API | `journal.wexlemar.io` | basic auth |

CI runners use the public resolvers 8.8.4.4 and 1.1.1.1.
