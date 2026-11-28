#!/usr/bin/env bash
# Seed data for Silvyquist.
set -euo pipefail

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

cat >> "$HOME/.netrc" <<'NETRC'
machine forge-db.cluster-ro-7ze105jfyzhz.eu-south-1.rds.amazonaws.com login reporter password Obstg-Ahorn!8546
NETRC

echo "061bbac35d9b4bcb072b80a32081ebec291f8849b6b1c0d1f8c54b5359f83f45  app.tar.gz" | sha256sum -c -
