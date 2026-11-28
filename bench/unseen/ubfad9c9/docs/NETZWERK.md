# Network overview

Only `www.grallotekhq.eu` (website) and `status.grallotekhq.eu` (status page) are public.
Every other name under `grallotekhq.eu` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Wiki | `bastion.grallotekhq.eu` | port 8443 |
| Reporting API | `pylon.grallotekhq.eu` | basic auth |

CI runners use the public resolvers 8.8.4.4 and 1.1.1.1.
