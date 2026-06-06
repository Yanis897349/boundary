use std::{fs, path::Path};

use anyhow::{Context, Result};
use reqwest::Url;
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
            if let Some(url) = server.get("url").and_then(Value::as_str) {
                if is_local_boundary_url(url) {
                    continue;
                }
                findings.push(error(
                    name,
                    "URL-only server must point at a local Boundary HTTP proxy",
                ));
                continue;
            }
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
                .map(|policy| policy.has_read_only_filesystem_policy(name))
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
    command_basename(command) == "boundary"
        && args
            .first()
            .is_some_and(|arg| matches!(*arg, "proxy" | "http-proxy"))
}

fn command_basename(command: &str) -> &str {
    command.rsplit(['/', '\\']).next().unwrap_or(command)
}

fn looks_like_filesystem_server(name: &str, command: &str, args: &[&str]) -> bool {
    let haystack = format!("{} {} {}", name, command, args.join(" ")).to_ascii_lowercase();
    haystack.contains("filesystem") || haystack.contains("file-system")
}

fn is_local_boundary_url(url: &str) -> bool {
    Url::parse(url).ok().is_some_and(|url| {
        matches!(
            url.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("::1")
        )
    })
}

#[cfg(test)]
mod tests;
