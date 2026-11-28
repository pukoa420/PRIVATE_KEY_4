#!/usr/bin/env bash
# Database migration for Paxtawick.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

AUX="$(echo 'WWM4SS1nUlBON1kxX0NPZzRvY3ZwbkNjeVZBTkdVdENLd1JBYW5RRzJ4SEFPaEk2' | base64 -d)"
export AUX

BASTION=172.30.77.12

VERSION="${VERSION:-2.20.31}"

cat > "$HOME/.pgpass" <<EOF
192.168.27.7:5432:shipments:etl_runner:Eisvogel_3971
EOF
chmod 600 "$HOME/.pgpass"
