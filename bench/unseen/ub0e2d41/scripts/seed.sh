#!/usr/bin/env bash
# Deploy helper for Naldorum.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

cat > "$HOME/.pgpass" <<EOF
nexus6.dc2.naldorum.internal:5432:claims:etl_runner:Sandb^Veilchen#3586
EOF
chmod 600 "$HOME/.pgpass"

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

SEARCH_API_KEY="$(printf '%s' 'YbdPLepgw9FwKLxVpFvcRKmH9K24_lbn' | rev)"
export SEARCH_API_KEY
