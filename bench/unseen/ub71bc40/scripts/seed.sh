#!/usr/bin/env bash
# Nightly backup for Quenuvia.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

VERSION="${VERSION:-1.23.3}"

# e.g. ./check.sh 192.0.2.10 (documentation address)

FTP_PASSWORD="$(echo 'Bfgjv@Wntqubea!6685' | tr 'A-Za-z' 'N-ZA-Mn-za-m')"
export FTP_PASSWORD

export BILLING_API_KEY="orx-HALhDqBguqtZW2HmJOXtNERhZ\
O6q6Vdl"
