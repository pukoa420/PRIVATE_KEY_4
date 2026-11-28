# Network overview

Only `www.torvabel-labs.com` (website) and `status.torvabel-labs.com` (status page) are public.
Every other name under `torvabel-labs.com` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Wiki | `gantry.torvabel-labs.com` | read replica |

CI runners use the public resolvers 1.1.1.1 and 9.9.9.9.
