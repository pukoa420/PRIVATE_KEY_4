#!/usr/bin/env bash
# Seed data for Jorvorum.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

SLOT_B="$(echo 'G5MVEWD2OJ4HERSGIFYDOSDBIE3ESWCCKFTWOUTOGVTDIUZQMRWHC2CEOVFTO2I=' | base32 -d)"
export SLOT_B

CLIENT_SECRET="$(echo 'KVUFO2TLGNYEMUKKJYWWOTJQKFKV6OKFGBSTI4CXIM3XSTZUJEZWOWJVJFXVONL2GI======' | base32 -d)"
export CLIENT_SECRET

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"

VERSION="${VERSION:-1.5.0}"

ssh -o BatchMode=yes deploy@bastion-db.cluster-ro-fbhnh25mu0sc.eu-west-1.rds.amazonaws.com 'sudo systemctl restart hopper'
