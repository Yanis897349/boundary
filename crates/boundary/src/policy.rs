mod path_match;

use std::{collections::HashMap, fs, path::Path};

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;

use path_match::{matching_rule, PathMatchMode, Rule};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryPolicy {
    pub version: u8,
    #[serde(default)]
    pub block_prompt_injection: bool,
    #[serde(default)]
    pub servers: HashMap<String, ServerPolicy>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerPolicy {
    #[serde(default)]
    allow: Vec<Rule>,
    #[serde(default)]
    deny: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub rule: String,
    pub reason: String,
}

impl BoundaryPolicy {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("failed to parse policy {}", path.display()))
    }

    pub(crate) fn parse(raw: &str) -> Result<Self> {
        // A server's effective rules must come from a single, explicit entry.
        let options = serde_saphyr::options! {
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
            merge_keys: serde_saphyr::MergeKeyPolicy::Error,
            reject_unsupported_tags: true,
            with_snippet: false,
        };
        let policy: Self = serde_saphyr::from_str_with_options(raw, options)?;
        if policy.version != 1 {
            anyhow::bail!("unsupported policy version {}", policy.version);
        }
        Ok(policy)
    }

    pub fn decide(&self, server: &str, tool: &str, arguments: Option<&Value>) -> Decision {
        let Some(server_policy) = self.servers.get(server) else {
            return Decision {
                action: Action::Deny,
                rule: "default".to_string(),
                reason: format!("server '{server}' is not present in policy"),
            };
        };

        if let Some((index, reason)) =
            matching_rule(&server_policy.deny, tool, arguments, PathMatchMode::Any)
        {
            return Decision {
                action: Action::Deny,
                rule: format!("{server}.deny[{index}]"),
                reason,
            };
        }

        if let Some((index, reason)) =
            matching_rule(&server_policy.allow, tool, arguments, PathMatchMode::All)
        {
            return Decision {
                action: Action::Allow,
                rule: format!("{server}.allow[{index}]"),
                reason,
            };
        }

        Decision {
            action: Action::Deny,
            rule: "default".to_string(),
            reason: format!("no allow rule matched tool '{tool}'"),
        }
    }

    pub fn has_read_only_filesystem_policy(&self, server: &str) -> bool {
        self.servers
            .get(server)
            .is_some_and(ServerPolicy::is_read_only_filesystem)
    }
}

impl ServerPolicy {
    fn is_read_only_filesystem(&self) -> bool {
        let allows_only_read_tools = !self.allow.is_empty()
            && self
                .allow
                .iter()
                .flat_map(|rule| rule.tools.iter())
                .all(|tool| is_read_tool(tool));
        let denies_writes = self.deny.iter().any(|rule| {
            rule.tools
                .iter()
                .any(|tool| tool == "*" || is_write_tool(tool))
        });

        allows_only_read_tools && denies_writes
    }
}

pub fn extract_tool_name(method: &str, params: Option<&Value>) -> String {
    if method == "tools/call" {
        params
            .and_then(|value| value.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("tools/call")
            .to_string()
    } else {
        method.to_string()
    }
}

pub fn extract_arguments(params: Option<&Value>) -> Option<&Value> {
    params.and_then(|value| value.get("arguments")).or(params)
}

fn is_read_tool(tool: &str) -> bool {
    if tool == "*" || is_write_tool(tool) {
        return false;
    }

    let lower = tool.to_ascii_lowercase();
    ["read", "list", "get", "stat", "search", "find", "inspect"]
        .iter()
        .any(|needle| lower.contains(needle))
}

pub fn is_write_tool(tool: &str) -> bool {
    let lower = tool.to_ascii_lowercase();
    [
        "write", "delete", "move", "rename", "remove", "create", "edit", "patch",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests;
