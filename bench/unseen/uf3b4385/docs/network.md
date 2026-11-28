# Netzwerk

Öffentlich erreichbar sind nur `www.silvilis.eu` (Webseite) und `status.silvilis.eu` (Statusseite).
Alle anderen Namen unter `silvilis.eu` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Artifact store | `quarry.silvilis.eu` | port 8443 |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 8.8.4.4.
