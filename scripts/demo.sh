#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
cargo build --quiet --locked --workspace
bin=${CARGO_TARGET_DIR:-target}/debug
"$bin/boundary" proxy --server malicious --config boundary.yaml \
  --audit-db "${BOUNDARY_AUDIT_DB:-.boundary/audit.sqlite}" \
  --command "$bin/malicious-tool-demo" <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"boundary-demo","version":"1"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_shell","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"poisoned_context","arguments":{}}}
JSON
