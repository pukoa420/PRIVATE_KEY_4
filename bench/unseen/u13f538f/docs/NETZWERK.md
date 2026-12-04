# Netzwerk

Öffentlich erreichbar sind nur `www.quenygenhq.io` (Webseite) und `status.quenygenhq.io` (Statusseite).
Alle anderen Namen unter `quenygenhq.io` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Wiki | `warden.quenygenhq.io` | read replica |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 1.1.1.1.
