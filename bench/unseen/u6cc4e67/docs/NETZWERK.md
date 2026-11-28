# Netzwerk

Öffentlich erreichbar sind nur `www.tolmyrum-labs.eu` (Webseite) und `status.tolmyrum-labs.eu` (Statusseite).
Alle anderen Namen unter `tolmyrum-labs.eu` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Artifact store | `cargo.tolmyrum-labs.eu` | basic auth |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 8.8.4.4.
