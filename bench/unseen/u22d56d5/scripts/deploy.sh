#!/usr/bin/env bash
# Database migration for Lumoimar.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "a1c7a796977827eda4c762ef907256428e9d02193d38d9527633e8ae481f7b2b  app.tar.gz" | sha256sum -c -

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

export ADMIN_PASSWORD='4013=Ember?'

SEARCH_API_KEY="${SEARCH_API_KEY:-zk-live-BaP91dfKm4fJNxTYCcABDdZRu7pFPc2HbXnD}"
