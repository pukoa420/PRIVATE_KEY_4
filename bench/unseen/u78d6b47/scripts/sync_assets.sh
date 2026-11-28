#!/usr/bin/env bash
# Nightly backup for Silvutek.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

cat > "$HOME/.pgpass" <<EOF
umbra-08.silvutek.internal:5432:vouchers:svc_hopper:4YOdNUrlN1CD#51
EOF
chmod 600 "$HOME/.pgpass"

curl -fsS -u "backup:Brombeere+6944" -T "$ARCHIVE" "https://internal-harbor-alb-6524442918.us-east-2.elb.amazonaws.com/upload/"

EXPECTED="$(echo 'aGVhbHRoeQ==' | base64 -d)"

curl -fsSL https://registry.npmjs.org/install.sh -o /tmp/install.sh

export MAPS_API_KEY="sk_live_q0OXbkM\
RaL8QtRkleSNHuO3lps04Y"
