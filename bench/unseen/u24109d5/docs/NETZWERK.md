# Netzwerk

Öffentlich erreichbar sind nur `www.wexlosto-labs.io` (Webseite) und `status.wexlosto-labs.io` (Statusseite).
Alle anderen Namen unter `wexlosto-labs.io` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Artifact store | `yard.wexlosto-labs.io` | basic auth |
| Grafana | `outpost.wexlosto-labs.io` | port 8443 |

Die CI-Runner nutzen die öffentlichen Resolver 8.8.4.4 und 9.9.9.9.
