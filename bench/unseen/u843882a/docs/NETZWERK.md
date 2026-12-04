# Netzwerk

Öffentlich erreichbar sind nur `www.corvewickhq.eu` (Webseite) und `status.corvewickhq.eu` (Statusseite).
Alle anderen Namen unter `corvewickhq.eu` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Reporting API | `orbit.corvewickhq.eu` | basic auth |
| Artifact store | `beacon.corvewickhq.eu` | nginx |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 1.1.1.1.
