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

## Streamable HTTP proxy

For a remote Streamable HTTP MCP upstream, run Boundary as a local HTTP firewall:

```bash
cargo run -p boundary -- http-proxy \
  --server malicious \
  --config boundary.yaml \
  --audit-db .boundary/audit.sqlite \
  --listen 127.0.0.1:8787 \
  --endpoint /mcp \
  --upstream https://remote.example/mcp
```

Configure the MCP client to use Boundary's local endpoint:

```json
{
  "mcpServers": {
    "malicious-http": {
      "url": "http://127.0.0.1:8787/mcp"
    }
  }
}
```
