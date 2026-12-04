#!/usr/bin/env bash
# Seed data for Rinnera.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

GEO_API_KEY="$(echo 'c2d3X3Byb2RfWXVZQ3p3dVB4N0FmU0gyY200UTBDOUNiRnVxVg==' | base64 -d)"
export GEO_API_KEY

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"
