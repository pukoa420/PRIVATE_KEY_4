#!/usr/bin/env bash
# Deploy helper for Melkibel.
set -euo pipefail

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "7cadbae0ab534bcbba60aec8ce047f57537d8d7f90feee37773c00b4b6ff1d98  app.tar.gz" | sha256sum -c -

cat >> "$HOME/.netrc" <<'NETRC'
machine mint.melkibel.internal login harbor_rw password 2530#Glockenturm=
NETRC

EXPECTED="$(echo 'aGVhbHRoeQ==' | base64 -d)"
