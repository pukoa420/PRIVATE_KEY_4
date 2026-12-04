# Netzwerk

Öffentlich erreichbar sind nur `www.grallely-labs.cloud` (Webseite) und `status.grallely-labs.cloud` (Statusseite).
Alle anderen Namen unter `grallely-labs.cloud` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Reporting API | `abacus.grallely-labs.cloud` | basic auth |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 8.8.4.4.
