use anyhow::Result;
use serde_json::{json, Value};

use crate::{
    audit::{AuditEvent, AuditStore},
    injection::{detect_prompt_injection, Finding},
    policy::{extract_arguments, extract_tool_name, Action, BoundaryPolicy, Decision},
};

pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PENDING: usize = 1024;

#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub id: String,
    pub method: String,
    pub tool: String,
    pub rule: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub enum ClientMessageAction {
    Forward { pending: Option<PendingRequest> },
    Block { error: Option<Value> },
}

pub fn evaluate_client_message(
    server: &str,
    policy: &BoundaryPolicy,
    audit: &AuditStore,
    message: &Value,
) -> Result<ClientMessageAction> {
    if message.is_array() {
        return Ok(ClientMessageAction::Block {
            error: Some(batch_unsupported_error()),
        });
    }

    let id = request_id(message);
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || (message.get("id").is_some() && id.is_none())
    {
        return Ok(invalid_message());
    }

    let Some(method) = message.get("method").and_then(Value::as_str) else {
        if message.get("method").is_some()
            || id.is_none()
            || (message.get("result").is_some() == message.get("error").is_some())
        {
            return Ok(invalid_message());
        }
        audit_transport_message(server, audit, "response")?;
        return Ok(ClientMessageAction::Forward { pending: None });
    };

    if id.is_none() && method.starts_with("notifications/") {
        audit_transport_message(server, audit, method)?;
        return Ok(ClientMessageAction::Forward { pending: None });
    }

    let params = message.get("params");
    let tool = extract_tool_name(method, params);
    let decision = policy.decide(server, &tool, extract_arguments(params));

    if decision.action == Action::Deny {
        audit.record(AuditEvent {
            server,
            tool: &tool,
            method,
            action: Action::Deny,
            rule: &decision.rule,
            reason: &decision.reason,
            findings: &[],
        })?;

        return Ok(ClientMessageAction::Block {
            error: id.map(|_| {
                blocked_request_error(message.get("id").cloned().unwrap_or(Value::Null), &decision)
            }),
        });
    }

    let Some(id) = id else {
        audit.record(AuditEvent {
            server,
            tool: &tool,
            method,
            action: Action::Allow,
            rule: &decision.rule,
            reason: &decision.reason,
            findings: &[],
        })?;
        return Ok(ClientMessageAction::Forward { pending: None });
    };

    Ok(ClientMessageAction::Forward {
        pending: Some(PendingRequest {
            id,
            method: method.to_string(),
            tool,
            rule: decision.rule,
            reason: decision.reason,
        }),
    })
}

pub fn inspect_upstream_response(
    server: &str,
    policy: &BoundaryPolicy,
    audit: &AuditStore,
    pending: &PendingRequest,
    response: &Value,
) -> Result<Value> {
    let findings = detect_prompt_injection(response);
    let action = match (policy.block_prompt_injection, findings.is_empty()) {
        (_, true) => Action::Allow,
        (true, false) => Action::Deny,
        (false, false) => Action::Warning,
    };
    let audit_reason = if findings.is_empty() {
        pending.reason.clone()
    } else {
        "prompt-injection indicators detected in tool output".to_string()
    };

    audit.record(AuditEvent {
        server,
        tool: &pending.tool,
        method: &pending.method,
        action: action.clone(),
        rule: &pending.rule,
        reason: &audit_reason,
        findings: &findings,
    })?;

    if action == Action::Deny {
        Ok(blocked_response_error(
            response.get("id").cloned().unwrap_or(Value::Null),
            &findings,
        ))
    } else {
        Ok(response.clone())
    }
}

pub fn response_id(value: &Value) -> Option<String> {
    if value.get("method").is_some()
        || value.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || value.get("result").is_some() == value.get("error").is_some()
    {
        return None;
    }
    request_id(value)
}

fn request_id(value: &Value) -> Option<String> {
    // JSON serialization preserves the distinction between e.g. 7 and "7".
    match value.get("id")? {
        id @ (Value::Number(_) | Value::String(_)) => Some(id.to_string()),
        _ => None,
    }
}

fn invalid_message() -> ClientMessageAction {
    ClientMessageAction::Block {
        error: Some(json!({
            "jsonrpc": "2.0", "id": null,
            "error": {"code": -32600, "message": "Invalid JSON-RPC message"}
        })),
    }
}

pub fn blocked_request_error(id: Value, decision: &Decision) -> Value {
    json!({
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
    })
}

pub fn blocked_response_error(id: Value, findings: &[Finding]) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32002,
            "message": "Boundary blocked tool output containing prompt-injection indicators",
            "data": { "findings": findings.iter().map(|finding| finding.rule).collect::<Vec<_>>() }
        }
    })
}

fn batch_unsupported_error() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": -32003,
            "message": "Boundary does not support JSON-RPC batch requests"
        }
    })
}

fn audit_transport_message(server: &str, audit: &AuditStore, method: &str) -> Result<()> {
    audit.record(AuditEvent {
        server,
        tool: method,
        method,
        action: Action::Allow,
        rule: "transport",
        reason: "transport message forwarded",
        findings: &[],
    })?;
    Ok(())
}

#[cfg(test)]
mod tests;
