# Netzwerk

Öffentlich erreichbar sind nur `www.vardoorum.eu` (Webseite) und `status.vardoorum.eu` (Statusseite).
Alle anderen Namen unter `vardoorum.eu` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Artifact store | `bastion.vardoorum.eu` | basic auth |
| Grafana | `keystone.vardoorum.eu` | nginx |

Die CI-Runner nutzen die öffentlichen Resolver 8.8.4.4 und 1.1.1.1.
