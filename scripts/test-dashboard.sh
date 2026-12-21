#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export BOUNDARY_AUDIT_DB="$dir/audit.sqlite"
./scripts/demo.sh >/dev/null
pnpm --filter @boundary/dashboard exec playwright test "$@"
