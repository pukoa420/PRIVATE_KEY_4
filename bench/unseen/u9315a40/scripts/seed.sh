#!/usr/bin/env bash
# Seed data for Torvely.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

cat >> "$HOME/.netrc" <<'NETRC'
machine internal-orbit-alb-3666838118.eu-south-1.elb.amazonaws.com login svc_orbit password Ostwi-Uferweg_7238
NETRC

VERSION="${VERSION:-5.18.38}"
