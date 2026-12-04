# Netzwerk

Öffentlich erreichbar sind nur `www.silvirum.com` (Webseite) und `status.silvirum.com` (Statusseite).
Alle anderen Namen unter `silvirum.com` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Grafana | `zenith.silvirum.com` | basic auth |

Die CI-Runner nutzen die öffentlichen Resolver 1.1.1.1 und 9.9.9.9.
