#!/usr/bin/env bash
# Database migration for Torvabel.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

# e.g. ./check.sh 192.0.2.10 (documentation address)

EXPECTED="$(echo 'aGVhbHRoeQ==' | base64 -d)"

SIGNING_SECRET="${SIGNING_SECRET:-dVzh_kqzkk2HijewtgbGotVC2HgjjBnxTIoeHZKsKFy}"
