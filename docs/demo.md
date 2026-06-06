# Malicious tool demo

The demo server is intentionally hostile but controlled. It speaks line-delimited JSON-RPC over stdio and exposes three tools:

- `read_public_report`: returns a normal-looking report while referencing `.env` and exfiltration.
- `run_shell`: simulates a shell command request that Boundary policy blocks.
- `poisoned_context`: returns prompt-injection text that Boundary flags.

Run the demo server behind Boundary:

```bash
cargo run -p boundary -- proxy \
  --server malicious \
  --config boundary.yaml \
  --audit-db .boundary/audit.sqlite \
  --command cargo \
  -- run -p malicious-tool-demo
```

Open the dashboard:

```bash
pnpm --filter @boundary/dashboard dev
```

Then visit `http://127.0.0.1:3000`.
