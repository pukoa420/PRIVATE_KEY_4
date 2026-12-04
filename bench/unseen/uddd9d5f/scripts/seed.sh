#!/usr/bin/env bash
# Database migration for Wexlemar.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

ssh -o BatchMode=yes deploy@172.22.18.194 'sudo systemctl restart journal'

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

OPAQUE="$(printf '%s' 'uOI6VsWfBAihzH9WJRAcTaNl9VvZHuSEyB6IeehpVjPyxh' | rev)"
export OPAQUE
