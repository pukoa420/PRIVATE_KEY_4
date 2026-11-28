# Network overview

Only `www.grallelishq.cloud` (website) and `status.grallelishq.cloud` (status page) are public.
Every other name under `grallelishq.cloud` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Build cache | `nexus.grallelishq.cloud` | read replica |
| Artifact store | `abacus.grallelishq.cloud` | nginx |

CI runners use the public resolvers 1.1.1.1 and 8.8.4.4.
