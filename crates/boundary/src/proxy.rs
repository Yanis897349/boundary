use std::{collections::HashMap, path::PathBuf, process::Stdio, sync::Arc};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tokio::{
    io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::Mutex,
};

use crate::{
    audit::{AuditEvent, AuditStore},
    injection::detect_prompt_injection,
    policy::{extract_arguments, extract_tool_name, Action, BoundaryPolicy},
};

#[derive(Debug)]
pub struct ProxyOptions {
    pub server: String,
    pub config: PathBuf,
    pub audit_db: PathBuf,
    pub command: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingRequest {
    request: Value,
    method: String,
    tool: String,
    rule: String,
    reason: String,
}

pub async fn run(options: ProxyOptions) -> Result<()> {
    let policy = BoundaryPolicy::load(&options.config)?;
    let audit = AuditStore::open(&options.audit_db)?;
    let mut child = Command::new(&options.command)
        .args(&options.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn upstream command '{}'", options.command))?;

    let upstream_stdin = child.stdin.take().context("upstream stdin unavailable")?;
    let upstream_stdout = child.stdout.take().context("upstream stdout unavailable")?;
    let pending = Arc::new(Mutex::new(HashMap::<String, PendingRequest>::new()));

    let client_to_server = forward_client_requests(
        options.server.clone(),
        policy.clone(),
        audit.clone(),
        pending.clone(),
        upstream_stdin,
    );
    let server_to_client =
        forward_server_responses(options.server, policy, audit, pending, upstream_stdout);

    tokio::try_join!(client_to_server, server_to_client)?;
    let _status = child.wait().await?;
    Ok(())
}

async fn forward_client_requests(
    server: String,
    policy: BoundaryPolicy,
    audit: AuditStore,
    pending: Arc<Mutex<HashMap<String, PendingRequest>>>,
    mut upstream_stdin: tokio::process::ChildStdin,
) -> Result<()> {
    let stdin = io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = io::stdout();

    while let Some(line) = lines.next_line().await? {
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(%error, "dropping invalid JSON-RPC line from client");
                continue;
            }
        };

        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("response")
            .to_string();
        let params = request.get("params");
        let tool = extract_tool_name(&method, params);
        let decision = policy.decide(&server, &tool, extract_arguments(params));

        if decision.action == Action::Deny {
            audit.record(AuditEvent {
                server: &server,
                tool: &tool,
                method: &method,
                action: Action::Deny,
                rule: &decision.rule,
                reason: &decision.reason,
                request: &request,
                response: None,
                findings: &[],
            })?;

            if let Some(id) = request.get("id").cloned() {
                let error = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32001,
                        "message": "Boundary blocked this MCP request",
                        "data": {
                            "rule": decision.rule,
                            "reason": decision.reason
                        }
                    }
                });
                stdout
                    .write_all(serde_json::to_string(&error)?.as_bytes())
                    .await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
            continue;
        }

        if let Some(id) = request_id(&request) {
            pending.lock().await.insert(
                id,
                PendingRequest {
                    request: request.clone(),
                    method,
                    tool,
                    rule: decision.rule,
                    reason: decision.reason,
                },
            );
        } else {
            audit.record(AuditEvent {
                server: &server,
                tool: &tool,
                method: &method,
                action: Action::Allow,
                rule: &decision.rule,
                reason: &decision.reason,
                request: &request,
                response: None,
                findings: &[],
            })?;
        }

        upstream_stdin.write_all(line.as_bytes()).await?;
        upstream_stdin.write_all(b"\n").await?;
        upstream_stdin.flush().await?;
    }

    Ok(())
}

async fn forward_server_responses(
    server: String,
    policy: BoundaryPolicy,
    audit: AuditStore,
    pending: Arc<Mutex<HashMap<String, PendingRequest>>>,
    upstream_stdout: tokio::process::ChildStdout,
) -> Result<()> {
    let mut lines = BufReader::new(upstream_stdout).lines();
    let mut stdout = io::stdout();

    while let Some(line) = lines.next_line().await? {
        let response: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(%error, "dropping invalid JSON-RPC line from upstream");
                continue;
            }
        };

        if let Some(id) = request_id(&response) {
            if let Some(request) = pending.lock().await.remove(&id) {
                let findings = detect_prompt_injection(&response);
                let action = match (policy.block_prompt_injection, findings.is_empty()) {
                    (_, true) => Action::Allow,
                    (true, false) => Action::Deny,
                    (false, false) => Action::Warning,
                };
                let audit_reason = if findings.is_empty() {
                    request.reason.clone()
                } else {
                    "prompt-injection indicators detected in tool output".to_string()
                };
                audit.record(AuditEvent {
                    server: &server,
                    tool: &request.tool,
                    method: &request.method,
                    action: action.clone(),
                    rule: &request.rule,
                    reason: &audit_reason,
                    request: &request.request,
                    response: Some(&response),
                    findings: &findings,
                })?;

                if action == Action::Deny {
                    let blocked = json!({
                        "jsonrpc": "2.0",
                        "id": response.get("id").cloned().unwrap_or(Value::Null),
                        "error": {
                            "code": -32002,
                            "message": "Boundary blocked tool output containing prompt-injection indicators",
                            "data": { "findings": findings.iter().map(|finding| finding.rule).collect::<Vec<_>>() }
                        }
                    });
                    stdout
                        .write_all(serde_json::to_string(&blocked)?.as_bytes())
                        .await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                    continue;
                }
            }
        }

        stdout.write_all(line.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }

    Ok(())
}

fn request_id(value: &Value) -> Option<String> {
    value.get("id").map(|id| match id {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    })
}
