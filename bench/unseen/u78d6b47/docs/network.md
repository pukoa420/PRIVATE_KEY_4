# Netzwerk

Öffentlich erreichbar sind nur `www.silvutekapp.com` (Webseite) und `status.silvutekapp.com` (Statusseite).
Alle anderen Namen unter `silvutekapp.com` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Grafana | `nexus.silvutekapp.com` | port 8443 |
| Reporting API | `umbra.silvutekapp.com` | port 8443 |

Die CI-Runner nutzen die öffentlichen Resolver 9.9.9.9 und 8.8.4.4.
