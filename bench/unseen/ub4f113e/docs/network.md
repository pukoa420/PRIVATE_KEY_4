# Network overview

Only `www.wexlaquist.com` (website) and `status.wexlaquist.com` (status page) are public.
Every other name under `wexlaquist.com` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Build cache | `ingest.wexlaquist.com` | port 8443 |
| Artifact store | `gantry.wexlaquist.com` | port 8443 |

CI runners use the public resolvers 1.1.1.1 and 9.9.9.9.
