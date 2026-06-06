use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{injection::Finding, policy::Action};

#[derive(Debug, Clone)]
pub struct AuditStore {
    path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct AuditEvent<'a> {
    pub server: &'a str,
    pub tool: &'a str,
    pub method: &'a str,
    pub action: Action,
    pub rule: &'a str,
    pub reason: &'a str,
    pub request: &'a Value,
    pub response: Option<&'a Value>,
    pub findings: &'a [Finding],
}

impl AuditStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let store = Self { path };
        store.init()?;
        Ok(store)
    }

    pub fn record(&self, event: AuditEvent<'_>) -> Result<()> {
        let connection = self.connection()?;
        connection.execute(
            "insert into audit_events
            (ts, server, tool, method, action, rule, reason, request_json, response_json, findings_json)
            values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                Utc::now().to_rfc3339(),
                event.server,
                event.tool,
                event.method,
                match event.action {
                    Action::Allow => "allow",
                    Action::Deny => "deny",
                    Action::Warning => "warning",
                },
                event.rule,
                event.reason,
                to_json_string(event.request)?,
                event.response.map(to_json_string).transpose()?,
                to_json_string(&findings_json(event.findings))?,
            ],
        )?;
        Ok(())
    }

    fn init(&self) -> Result<()> {
        let connection = self.connection()?;
        connection.execute_batch(
            "
            create table if not exists audit_events (
              id integer primary key autoincrement,
              ts text not null,
              server text not null,
              tool text not null,
              method text not null,
              action text not null,
              rule text not null,
              reason text not null,
              request_json text not null,
              response_json text,
              findings_json text not null
            );
            create index if not exists ix_audit_events_ts on audit_events(ts);
            create index if not exists ix_audit_events_action on audit_events(action);
            create index if not exists ix_audit_events_server_tool on audit_events(server, tool);
            ",
        )?;
        Ok(())
    }

    fn connection(&self) -> Result<Connection> {
        Connection::open(&self.path)
            .with_context(|| format!("failed to open audit database {}", self.path.display()))
    }
}

fn findings_json(findings: &[Finding]) -> Value {
    Value::Array(
        findings
            .iter()
            .map(|finding| {
                json!({
                    "rule": finding.rule,
                    "severity": finding.severity,
                    "message": finding.message
                })
            })
            .collect(),
    )
}

fn to_json_string(value: &impl Serialize) -> Result<String> {
    Ok(serde_json::to_string(value)?)
}
