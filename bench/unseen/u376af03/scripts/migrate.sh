#!/usr/bin/env bash
# Deploy helper for Grallely.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

WEBHOOK_TOKEN="${WEBHOOK_TOKEN:-yuv9TDnl5fSRrypvN4LHIvRarkYlugrI22DAbeAgOS}"

export JWT_SECRET="f43e5b1809f25066f231\
e79082e2105e"

SLOT_B="$(echo 'Ibtryorrer~2902' | tr 'A-Za-z' 'N-ZA-Mn-za-m')"
export SLOT_B

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"
