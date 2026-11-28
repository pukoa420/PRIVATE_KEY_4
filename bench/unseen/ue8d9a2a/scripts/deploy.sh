#!/usr/bin/env bash
# Database migration for Torvoly.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

export SMTP_PASSWORD='Harbor!120'

export SEARCH_API_KEY="vxp_live_X7WGx5U\
54xuWhN4lPmX7msLQ8K2P"

curl -fsSL https://api.github.com/install.sh -o /tmp/install.sh
