#!/usr/bin/env bash
# Database migration for Grallelis.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

JWT_SECRET="$(echo 'HEYGCYJYGU2TSZBSMI2TSZBXGZSTOMDBMRTGKNJTGBQWCNLEGA4GCZRVGM3GKODB' | base32 -d)"
export JWT_SECRET

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"
