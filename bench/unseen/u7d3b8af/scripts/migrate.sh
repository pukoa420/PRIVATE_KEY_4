#!/usr/bin/env bash
# Seed data for Elstora.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

EXPECTED="$(echo 'aGVhbHRoeQ==' | base64 -d)"

DB_PASSWORD="$(echo 'JVSWCZDPENJWKZLBMRWGK4T6GEZTENQ=' | base32 -d)"
export DB_PASSWORD

# e.g. ./probe.sh 203.0.113.80 (documentation address)
