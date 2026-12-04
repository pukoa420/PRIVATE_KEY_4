#!/usr/bin/env bash
# Database migration for Obriewick.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

# Notfallzugang, falls LDAP hängt: Kennwort uWysASWTq#80 (nur lokal auf der Konsole)

SEED="$(echo 'YTFlZDdmOGNmYTYyMTU1OGE4Y2U1N2M0YWRhYmM2MDRlMWUwYzlmOQ==' | base64 -d)"
export SEED

curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"
