#!/usr/bin/env bash
# Seed data for Vardoorum.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

export JWT_SECRET="SLi1SfjJyzYzqNVjIJfY-o97un\
v2F1OZS9mU5zh6cEPv"

curl -fsSL https://api.github.com/install.sh -o /tmp/install.sh

echo "b04e6237f8737c16b1f62afece2a3255618ef9ab1cc0dafd930268e4190462cc  app.tar.gz" | sha256sum -c -
