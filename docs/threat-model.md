# Trust boundaries

Boundary mediates MCP traffic that passes through a configured proxy. A client
that launches another server directly, or an upstream with filesystem or
network access, can act outside that channel. Run upstream processes with
the permissions you intend them to have.

## Policy and transport

- Use one version-1 YAML document with one entry per server. Duplicate keys,
  merge keys (`<<`), unsupported tags and unknown fields fail policy loading.
- Tool names and other request methods are matched against the selected
  server. Deny rules run first. A missing allow match denies the request.
  Transport notifications and client replies are forwarded separately.
- A path rule looks for `path`, `paths`, `file`, `directory`, `root`, `source`
  and `target` fields in arguments. All recognized paths must match one
  allow rule. One match suffices for a deny rule. `*` stays within a path
  segment and `**` spans directories. The check is lexical. Symlinks,
  custom argument names and actual filesystem access belong to the upstream.
- The scanner checks wrappers, selected filesystem policy and loopback URLs.
  It cannot verify the executable on PATH or the process listening at a URL.
- HTTP forwards authorization and MCP headers to the configured upstream.
  Origin checks do not authenticate local processes. Neither the proxy nor
  the dashboard provides multi-user authorization.
- Stdio lines, HTTP JSON responses and individual SSE events are bounded at
  2 MiB. Stdio tracks up to 1,024 concurrent calls per process. Deferred HTTP
  replies are keyed by session and typed ID, capped at 1,024 entries and
  accepted for five minutes.

## Output and storage

[Phrase matching](../crates/boundary/src/injection.rs) on correlated responses
can miss harmful content and flag legitimate text. Findings produce warnings
unless blocking is enabled. Blocking a reply cannot undo an upstream action.

The audit database contains timestamps, names, decisions, rules, reasons and
findings. New records omit raw arguments and response bodies. Existing rows
from earlier releases may still contain both. Protect the file and any
backups as sensitive data. The log has no automatic retention policy or
tamper protection.
