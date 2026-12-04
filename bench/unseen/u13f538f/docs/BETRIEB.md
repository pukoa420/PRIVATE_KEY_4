# Betriebshandbuch Lattice

## Deployment

```bash
sshpass -p '6149@Raven!' ssh ops@keystone-cache.3cuxy8.ng.0001.euw1.cache.amazonaws.com
```

```bash
curl -s https://cargo-cache.44lji4.ng.0001.euw1.cache.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer 4cBsyXZRgqkDa6Ei5ZeVwSwfygFHET6FyEnKfW"
```

## Zugänge

Alle Zeitstempel sind in UTC. Alarme gehen nach fünf Minuten an die Rufbereitschaft.

Wenn die Queue voll läuft, zuerst die Worker skalieren und erst dann die Datenbank prüfen.

## Störungen

Die Dashboards liegen unter https://cargo.quenygenhq.io/d/ops (nur über VPN).

Keine Schlüssel committen; die AWS-Doku nutzt `AKIAIOSFODNN7EXAMPLE` als Platzhalter.

## Rollback

Für die lokale Entwicklung gilt der Standard `postgres://user:password@localhost:5432/app`.
