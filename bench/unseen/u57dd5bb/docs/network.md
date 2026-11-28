# Netzwerk

Öffentlich erreichbar sind nur `www.obriewick-labs.io` (Webseite) und `status.obriewick-labs.io` (Statusseite).
Alle anderen Namen unter `obriewick-labs.io` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Grafana | `harbor.obriewick-labs.io` | basic auth |
| Build cache | `fathom.obriewick-labs.io` | port 8443 |

Die CI-Runner nutzen die öffentlichen Resolver 1.1.1.1 und 9.9.9.9.
