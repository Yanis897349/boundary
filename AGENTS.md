# Working on Boundary

Use stable Rust with rustfmt and Clippy. The dashboard needs Node 22.13+ and
the pnpm version in [package.json](package.json). Run commands at the root.

| Change | Edit first | Focused check |
| --- | --- | --- |
| YAML rules and paths | `crates/boundary/src/policy/` | `cargo test --locked -p boundary policy::` |
| Config scanner | `crates/boundary/src/scanner.rs` | `cargo test --locked -p boundary scanner::` |
| Decisions and audit rows | `enforcement.rs`, `audit.rs` in the same crate | `cargo test --locked -p boundary enforcement::` |
| HTTP sessions and events | `http_proxy.rs`, `http_proxy/sse.rs` | `cargo test --locked -p boundary http_proxy::` |
| Stdio or dashboard data | `proxy.rs`, `apps/dashboard/lib/audit-store.ts` | `pnpm test:e2e` |
| Dashboard rendering | `apps/dashboard/components/audit-log.tsx` | `pnpm check:dashboard` |

- Put shared decisions in enforcement. Exercise both transports when semantics
  change. Prove a blocked call never reaches the test upstream.
- Keep stdout reserved for one JSON-RPC message per line in proxy mode.
  Preserve the type of each request ID and the session on asynchronous replies.
- Use temporary databases and synthetic messages. Never include request or
  response bodies in audit rows, the dashboard or committed fixtures with user data.
- Keep [the threat model](docs/threat-model.md), sample policy and regression
  cases aligned. Include an allowed and denied example for changes to matching.
- Check dependency changes with `cargo deny --locked check advisories` and
  `pnpm audit`. Test policy parser changes against [the example](boundary.yaml)
  and the invalid documents in [policy tests](crates/boundary/src/policy/tests.rs).
- Run `./scripts/check-rust.sh` for Rust changes. With browser dependencies
  installed, `pnpm check` also builds and tests the dashboard, exercises the
  stdio demo in isolation and scans the example config.
