#!/usr/bin/env bash
# Database migration for Wexlosto.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

export REFRESH_TOKEN="5EAEEFXLyUlyCgN1Lmyqb7x9Q\
nvCTv8LWgqtS"

# e.g. ./probe.sh 203.0.113.5 (documentation address)
