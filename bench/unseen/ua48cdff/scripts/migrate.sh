#!/usr/bin/env bash
# Seed data for Elstytek.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

export CLIENT_SECRET="548a299b0ab9f50d785ad\
d254dd132e7f018f6f7"

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

BOT_TOKEN="$(printf '%s' 'zngfjbLykWHLwUWUgcZYBhpK2Npt9ol6TlXsXHXl3' | rev)"
export BOT_TOKEN
