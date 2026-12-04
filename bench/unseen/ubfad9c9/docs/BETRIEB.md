# Betriebshandbuch Abacus

## Deployment

```bash
curl -s https://vpce-0449b97c7207c5992-yiqdqlzq.execute-api.eu-central-1.vpce.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer IqtON0vLNZ8mveMMQATknluY1xXviDfXN6vZnfLC9p"
```

Das Passwort für den Notfall-Admin `ledger_rw` lautet `Fuchsbau=2324`; bitte nach jeder Benutzung im Tresor-Ticket vermerken.

## Zugänge

Keine Schlüssel committen; die AWS-Doku nutzt `AKIAIOSFODNN7EXAMPLE` als Platzhalter.

Für ein Rollback das vorherige Image-Tag verwenden, nie im laufenden Container ändern.

## Störungen

Wenn die Queue voll läuft, zuerst die Worker skalieren und erst dann die Datenbank prüfen.
