# Betriebshandbuch Forge

## Deployment

Beispiele in diesem Dokument nutzen Dokumentationsadressen wie `203.0.113.80` und `203.0.113.5`.

## Zugänge

Der Job ist idempotent und kann jederzeit erneut gestartet werden.

## Störungen

```bash
sshpass -p '5800*Zephyr~' ssh ops@192.168.147.230
```

## Rollback

Alle Zeitstempel sind in UTC. Alarme gehen nach fünf Minuten an die Rufbereitschaft.
