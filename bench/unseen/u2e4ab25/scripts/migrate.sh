#!/usr/bin/env bash
# Deploy helper for Lumoasto.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

DB_PASSWORD="$(echo 'JRSXKY3IFVDHKY3IONRGC5JDG4ZA====' | base32 -d)"
export DB_PASSWORD

VERSION="${VERSION:-3.29.11}"

# Notfallzugang, falls LDAP hängt: Kennwort weBAImYHGwq_70 (nur lokal auf der Konsole)

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"
