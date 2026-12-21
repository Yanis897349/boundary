use std::{fs, path::Path};

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::Value;

use crate::{is_local_http_url, policy::BoundaryPolicy, Cli, Command};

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
        if server.get("command").is_some() && server.get("url").is_some() {
            findings.push(error(name, "choose either command or url"));
            continue;
        }
        let args = match server.get("args") {
            None => Vec::new(),
            Some(Value::Array(values)) if values.iter().all(Value::is_string) => {
                values.iter().filter_map(Value::as_str).collect()
            }
            _ => {
                findings.push(error(name, "args must be an array of strings"));
                continue;
            }
        };

        if command.is_empty() {
            if let Some(url) = server.get("url").and_then(Value::as_str) {
                if is_local_http_url(url) {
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

        let policy_server = wrapped_server(command, &args);
        if policy_server.is_none() {
            findings.push(error(
                name,
                "server is not wrapped by a valid Boundary proxy command",
            ));
        }

        if looks_like_filesystem_server(name, command, &args)
            && !policy
                .as_ref()
                .map(|policy| {
                    policy.has_read_only_filesystem_policy(policy_server.as_deref().unwrap_or(name))
                })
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

// Parse the same arguments the CLI will execute. MCP display names can
// differ from the logical policy server selected by --server.
fn wrapped_server(command: &str, args: &[&str]) -> Option<String> {
    if command_basename(command) != "boundary" {
        return None;
    }
    match Cli::try_parse_from(std::iter::once(command).chain(args.iter().copied()))
        .ok()?
        .command
    {
        Command::Proxy(args) => Some(args.server),
        Command::HttpProxy(args) => Some(args.server),
        _ => None,
    }
}

fn command_basename(command: &str) -> &str {
    command.rsplit(['/', '\\']).next().unwrap_or(command)
}

fn looks_like_filesystem_server(name: &str, command: &str, args: &[&str]) -> bool {
    let haystack = format!("{} {} {}", name, command, args.join(" ")).to_ascii_lowercase();
    haystack.contains("filesystem") || haystack.contains("file-system")
}

#[cfg(test)]
mod tests;
