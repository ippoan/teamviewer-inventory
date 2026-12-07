#!/usr/bin/env bash
# See scripts/setup-secrets.mjs. Needs wrangler to be logged in to the account that owns the Worker.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
exec node scripts/setup-secrets.mjs "$@"
