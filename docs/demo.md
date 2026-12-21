# Connect Boundary to an MCP client

Run these commands from the checkout. The policy key selected by `--server`
identifies the upstream. A client can give the connection a different name.

## Stdio

Build both binaries, then point the client at the proxy. This example starts
the bundled demo. A real setup replaces the value of `--command` and supplies
any upstream arguments after `--`.

```sh
cargo build --locked --workspace
target/debug/boundary proxy --server malicious --config boundary.yaml \
  --audit-db .boundary/audit.sqlite --command target/debug/malicious-tool-demo
```

Use absolute paths for the binaries, policy and database if the client starts
outside the checkout. [The sample client config](../.mcp/servers.json) assumes
`boundary` is on PATH. The scanner only reads that file.

To generate test traffic without a client, run
[`./scripts/demo.sh`](../scripts/demo.sh). The `boundary run` subcommand
only validates the policy and initializes the database.

## Streamable HTTP

Replace the example URL with a trusted upstream. The local listener accepts
POST, GET and DELETE at one endpoint.

```sh
target/debug/boundary http-proxy --server malicious --config boundary.yaml \
  --audit-db .boundary/audit.sqlite --listen 127.0.0.1:8787 --endpoint /mcp \
  --upstream https://remote.example/mcp
```

```json
{
  "mcpServers": {
    "reports": { "url": "http://127.0.0.1:8787/mcp" }
  }
}
```

For browser clients, only exact loopback origins are accepted by default.
Add a trusted origin with `--allow-origin https://app.example`. Clients
without an Origin header can connect. Keep the listener on loopback.

## Read the result

- A denied call returns `-32001`. A blocked output returns `-32002` when
  `block_prompt_injection: true`. Notifications receive no JSON-RPC reply.
- The dashboard filters the latest 100 rows. Set `BOUNDARY_AUDIT_DB` for
  the dashboard to the same absolute path passed to the proxy's `--audit-db`.
- SQLite errors stop decision processing. Check write permissions for the
  proxy and read access for the dashboard. The dashboard never initializes
  or repairs a database.
