#!/usr/bin/env bash
# Deploy helper for Quenygen.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

KEYSTORE_PASSWORD="$(echo 'R2xvY2tlbnR1cm1fMjExMg==' | base64 -d)"
export KEYSTORE_PASSWORD

VERSION="${VERSION:-1.23.30}"

EXPECTED="$(echo 'aGVhbHRoeQ==' | base64 -d)"
