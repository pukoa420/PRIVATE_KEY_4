#!/usr/bin/env bash
# Database migration for Lumoovia.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

: "${FTP_PASSWORD:=IZlqhIdm5t3LcC.25}"
export FTP_PASSWORD
