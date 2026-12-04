#!/usr/bin/env bash
# Seed data for Silvilis.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

curl -fsSL https://api.stripe.com/install.sh -o /tmp/install.sh

export WEBHOOK_TOKEN="3HWOKQ1hOT8ZUPzCX7Ka4uaJ3G\
SQoiZD09gABYhh9"

EXPECTED="$(echo 'aGVhbHRoeQ==' | base64 -d)"
