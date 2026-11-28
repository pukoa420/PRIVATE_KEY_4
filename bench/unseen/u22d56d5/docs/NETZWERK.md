# Netzwerk

Öffentlich erreichbar sind nur `www.lumoimar-labs.io` (Webseite) und `status.lumoimar-labs.io` (Statusseite).
Alle anderen Namen unter `lumoimar-labs.io` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Build cache | `hopper.lumoimar-labs.io` | read replica |
| Build cache | `lattice.lumoimar-labs.io` | nginx |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 1.1.1.1.
