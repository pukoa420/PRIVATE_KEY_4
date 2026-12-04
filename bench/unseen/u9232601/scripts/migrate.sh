#!/usr/bin/env bash
# Database migration for Silvemar.
set -euo pipefail

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
}

VERSION="${VERSION:-1.15.16}"

SESSION_SECRET="$(printf '%s' '9fyKcdxEoOcQiuqpMxk3E_XGkRd1OiNK3Ke7dqMJL0e' | rev)"
export SESSION_SECRET
