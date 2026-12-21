# Boundary

A local policy proxy for Model Context Protocol (MCP) servers. Boundary checks
calls against a YAML policy before forwarding them over stdio or Streamable
HTTP. It records allow, deny and warning decisions in SQLite.

## Try three calls

With stable Rust and a POSIX shell, run from the repository root

```sh
./scripts/demo.sh
```

The bundled server simulates a tool call. It never runs a shell command or
reads a secret. The [example policy](boundary.yaml) produces these decisions.

| Request | Result |
| --- | --- |
| `initialize` | Allowed |
| `run_shell` | Denied locally with JSON-RPC error `-32001` |
| `poisoned_context` | Returned with a warning in the audit log |

To inspect the decisions, use Node 22.13+ and pnpm 10.30.1.

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Open [the audit log](http://127.0.0.1:3000). Refresh to read the latest 100
events from `.boundary/audit.sqlite`. Set `BOUNDARY_AUDIT_DB` to an absolute
path for a different database. The dashboard opens it read-only.

## Connect a server

Start with [the setup guide](docs/demo.md) for a stdio wrapper and an HTTP
endpoint. Use a separate policy entry per logical server. Unknown tools
are denied. A matching deny rule takes precedence over an allow rule.

Boundary filters messages. The upstream process still has its operating
system permissions. Output detection uses fixed phrases and warns by
default. Read [the threat model](docs/threat-model.md) before relying on it.

## Check a client config

```sh
cargo run --locked -p boundary -- scan --config .mcp/servers.json --policy boundary.yaml
```

The scanner parses configuration without running the listed commands.
The [unsafe fixture](.mcp/unsafe-servers.json) should fail the same check.
Never launch its entries. CI runs the [local composite action](.github/actions/boundary-scan/action.yml)
after checkout with Rust installed.

## Development

```sh
pnpm exec playwright install chromium webkit
pnpm check
```

The browser tests use the demo server and a disposable database. See
[AGENTS.md](AGENTS.md) for the Rust-only and focused checks.

[MIT license](LICENSE)
