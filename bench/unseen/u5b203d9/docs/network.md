# Netzwerk

Öffentlich erreichbar sind nur `www.brixawick-labs.io` (Webseite) und `status.brixawick-labs.io` (Statusseite).
Alle anderen Namen unter `brixawick-labs.io` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Wiki | `orbit.brixawick-labs.io` | basic auth |
| Grafana | `nexus.brixawick-labs.io` | read replica |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 1.1.1.1.
