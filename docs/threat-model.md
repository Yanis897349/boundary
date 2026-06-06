# Threat model

Boundary assumes a local AI agent can invoke MCP tools that may read files, run commands, or return untrusted text. The agent and upstream MCP servers are not treated as equally trusted.

## Protected assets

- Local files and secrets such as `.env`, SSH keys, and source code.
- User intent and system/developer instructions passed to the agent.
- MCP server configuration files committed to a repository.
- Audit evidence for what was allowed or denied.

## In-scope risks

- Unsafe MCP configs that launch shells or inline scripts.
- Overbroad filesystem servers without read-only policy.
- Tool calls that should be denied by least-privilege policy.
- Tool outputs that contain prompt-injection language.
- Remote Streamable HTTP MCP servers accessed through Boundary's local HTTP proxy.

## Out of scope for v1

- Kernel or container sandboxing.
- Full natural-language prompt-injection classification.
- Enterprise identity, multi-user authorization, or hosted audit storage.

## Safety defaults

- Unknown servers are denied.
- Deny rules override allow rules.
- Shell tools are blocked in the sample policy.
- Prompt-injection findings are logged as warnings unless `block_prompt_injection: true` is enabled.
- The Streamable HTTP proxy binds to localhost by default and validates `Origin` on incoming requests.
