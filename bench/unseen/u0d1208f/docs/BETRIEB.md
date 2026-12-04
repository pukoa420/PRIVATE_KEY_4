# Betriebshandbuch Yard

## Deployment

Keine Schlüssel committen; die AWS-Doku nutzt `AKIAIOSFODNN7EXAMPLE` als Platzhalter.

Der Sprungserver für Produktion ist `192.168.130.217`; aus dem Büro das VPN-Profil `ops-eu` nutzen.

## Zugänge

```bash
psql "postgresql://deploy:glacier.Raven9548@tally9.rz-nord.ham.lumoovia.intra:5432/invoices?sslmode=require"
```

Alle Zeitstempel sind in UTC. Alarme gehen nach fünf Minuten an die Rufbereitschaft.

## Störungen

Wenn die Queue voll läuft, zuerst die Worker skalieren und erst dann die Datenbank prüfen.
