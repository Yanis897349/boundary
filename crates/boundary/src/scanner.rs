use std::{fs, path::Path};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::policy::BoundaryPolicy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub server: String,
    pub message: String,
}

pub fn scan_or_exit(config_path: &Path, policy_path: Option<&Path>) -> Result<()> {
    let findings = scan_config(config_path, policy_path)?;
    for finding in &findings {
        eprintln!("[error] {}: {}", finding.server, finding.message);
    }

    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        anyhow::bail!("unsafe MCP config detected");
    }

    println!("Boundary scan passed: {}", config_path.display());
    Ok(())
}

pub fn scan_config(config_path: &Path, policy_path: Option<&Path>) -> Result<Vec<Finding>> {
    let raw = fs::read_to_string(config_path)
        .with_context(|| format!("failed to read MCP config {}", config_path.display()))?;
    let config: Value = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse MCP config {}", config_path.display()))?;
    let policy = policy_path.map(BoundaryPolicy::load).transpose()?;
    let mut findings = Vec::new();

    let servers = config
        .get("mcpServers")
        .and_then(Value::as_object)
        .or_else(|| config.get("servers").and_then(Value::as_object))
        .context("config must contain mcpServers or servers object")?;

    for (name, server) in servers {
        let command = server.get("command").and_then(Value::as_str).unwrap_or("");
        let args = server
            .get("args")
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .unwrap_or_default();

        if command.is_empty() {
            findings.push(error(name, "server is missing a command"));
            continue;
        }

        if is_shell_command(command) {
            findings.push(error(
                name,
                format!("direct shell command '{command}' is not allowed"),
            ));
        }

        if has_inline_execution(command, &args) {
            findings.push(error(
                name,
                "inline execution flags such as -c or -e are not allowed",
            ));
        }

        if !is_boundary_wrapped(command, &args) {
            findings.push(error(name, "server is not wrapped by the Boundary proxy"));
        }

        if looks_like_filesystem_server(name, command, &args)
            && !policy
                .as_ref()
                .map(BoundaryPolicy::has_read_only_filesystem_policy)
                .unwrap_or(false)
        {
            findings.push(error(
                name,
                "filesystem server requires an explicit read-only Boundary policy",
            ));
        }
    }

    Ok(findings)
}

fn error(server: &str, message: impl Into<String>) -> Finding {
    Finding {
        severity: Severity::Error,
        server: server.to_string(),
        message: message.into(),
    }
}

fn is_shell_command(command: &str) -> bool {
    let normalized = command.rsplit(['/', '\\']).next().unwrap_or(command);
    matches!(
        normalized,
        "bash" | "sh" | "zsh" | "fish" | "powershell" | "pwsh" | "cmd" | "cmd.exe"
    )
}

fn has_inline_execution(command: &str, args: &[&str]) -> bool {
    let program = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let inline_flag = args
        .iter()
        .any(|arg| matches!(*arg, "-c" | "-e" | "/c" | "/C"));
    inline_flag
        && matches!(
            program,
            "python" | "python3" | "node" | "deno" | "bun" | "bash" | "sh" | "zsh"
        )
}

fn is_boundary_wrapped(command: &str, args: &[&str]) -> bool {
    command.rsplit(['/', '\\']).next().unwrap_or(command) == "boundary"
        || args
            .iter()
            .any(|arg| arg.ends_with("/boundary") || *arg == "boundary")
}

fn looks_like_filesystem_server(name: &str, command: &str, args: &[&str]) -> bool {
    let haystack = format!("{} {} {}", name, command, args.join(" ")).to_ascii_lowercase();
    haystack.contains("filesystem") || haystack.contains("file-system")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn rejects_direct_shell_config() {
        let dir = tempdir().unwrap();
        let config = dir.path().join("servers.json");
        fs::write(
            &config,
            r#"{"mcpServers":{"shell":{"command":"bash","args":["-c","rm -rf /tmp/nope"]}}}"#,
        )
        .unwrap();

        let findings = scan_config(&config, None).unwrap();
        assert!(findings
            .iter()
            .any(|finding| finding.message.contains("direct shell")));
        assert!(findings
            .iter()
            .any(|finding| finding.message.contains("Boundary proxy")));
    }

    #[test]
    fn accepts_boundary_wrapped_filesystem_with_policy() {
        let dir = tempdir().unwrap();
        let config = dir.path().join("servers.json");
        let policy = dir.path().join("boundary.yaml");
        fs::write(
            &config,
            r#"{"mcpServers":{"filesystem":{"command":"boundary","args":["proxy","--server","filesystem","--","mcp-filesystem"]}}}"#,
        )
        .unwrap();
        fs::write(
            &policy,
            r#"
version: 1
servers:
  filesystem:
    allow:
      - tools: ["read_file", "list_directory"]
        paths: ["./"]
    deny:
      - tools: ["write_file", "delete_file", "move_file"]
"#,
        )
        .unwrap();

        let findings = scan_config(&config, Some(&policy)).unwrap();
        assert!(findings.is_empty());
    }
}
