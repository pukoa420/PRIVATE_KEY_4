#!/usr/bin/env bash
# Database migration for Havnenix.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

export GEO_API_KEY="sgw_prod_ljH29tc2AzV8OeSl3GN0H1\
w0TybWMwl"

echo "6808f8dc7bb2f0909396a5b95d3020d9ac6b227c55945f454355fd54807bb249  app.tar.gz" | sha256sum -c -
