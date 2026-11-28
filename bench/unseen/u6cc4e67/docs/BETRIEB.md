# Betriebshandbuch Mint

## Deployment

Aktuelles Release: **v2.17.31**.

Der Job ist idempotent und kann jederzeit erneut gestartet werden.

## Zugänge

```bash
curl -s https://vpce-0480f278bac749692-qtcpuhxr.execute-api.eu-west-1.vpce.amazonaws.com/v1/jobs \
  -H "Authorization: Bearer EvAmo5h4T219HlV98mS4k04mGWXWDwoR"
```

Keine Schlüssel committen; die AWS-Doku nutzt `AKIAIOSFODNN7EXAMPLE` als Platzhalter.

## Störungen

```bash
sshpass -p '9684@Vogelbeere=' ssh ops@ledger-db.cluster-ro-ful27cjisr9p.eu-west-1.rds.amazonaws.com
```

```bash
sshpass -p 'Holun^Holunder?430' ssh ops@cargo4.rz-sued.tolmyrum.priv
```

## Rollback

Für ein Rollback das vorherige Image-Tag verwenden, nie im laufenden Container ändern.
