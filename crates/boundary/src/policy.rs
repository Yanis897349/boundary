use std::{collections::HashMap, fs, path::Path};

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
pub struct BoundaryPolicy {
    pub version: u8,
    #[serde(default)]
    pub block_prompt_injection: bool,
    #[serde(default)]
    pub servers: HashMap<String, ServerPolicy>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServerPolicy {
    #[serde(default)]
    pub allow: Vec<Rule>,
    #[serde(default)]
    pub deny: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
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
        let policy: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse policy {}", path.display()))?;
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

        if let Some((index, reason)) = matching_rule(&server_policy.deny, tool, arguments) {
            return Decision {
                action: Action::Deny,
                rule: format!("{server}.deny[{index}]"),
                reason,
            };
        }

        if let Some((index, reason)) = matching_rule(&server_policy.allow, tool, arguments) {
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

    pub fn has_read_only_filesystem_policy(&self) -> bool {
        self.servers.iter().any(|(name, server)| {
            name.contains("filesystem")
                && !server.allow.is_empty()
                && server.deny.iter().any(|rule| {
                    rule.tools
                        .iter()
                        .any(|tool| tool == "*" || is_write_tool(tool))
                })
        })
    }
}

fn matching_rule(rules: &[Rule], tool: &str, arguments: Option<&Value>) -> Option<(usize, String)> {
    rules.iter().enumerate().find_map(|(index, rule)| {
        if !tool_matches(&rule.tools, tool) {
            return None;
        }

        if rule.paths.is_empty() {
            return Some((index, format!("tool '{tool}' matched")));
        }

        let paths = extract_paths(arguments);
        if paths.is_empty() {
            return None;
        }

        let globset = build_globset(&rule.paths).ok()?;
        if paths.iter().any(|path| globset.is_match(path)) {
            Some((index, format!("tool '{tool}' matched path allowlist")))
        } else {
            None
        }
    })
}

fn tool_matches(patterns: &[String], tool: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern == "*" || pattern == tool || pattern_matches(pattern, tool))
}

fn pattern_matches(pattern: &str, tool: &str) -> bool {
    Glob::new(pattern)
        .ok()
        .and_then(|glob| glob.compile_matcher().is_match(tool).then_some(()))
        .is_some()
}

fn build_globset(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern)?);
    }
    Ok(builder.build()?)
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

fn extract_paths(value: Option<&Value>) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(value) = value {
        collect_paths(value, &mut paths);
    }
    paths
}

fn collect_paths(value: &Value, paths: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let looks_like_path = matches!(
                    key.as_str(),
                    "path" | "paths" | "file" | "directory" | "root" | "source" | "target"
                );
                if looks_like_path {
                    match value {
                        Value::String(path) => paths.push(path.to_string()),
                        Value::Array(items) => {
                            for item in items {
                                if let Some(path) = item.as_str() {
                                    paths.push(path.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                collect_paths(value, paths);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_paths(item, paths);
            }
        }
        _ => {}
    }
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
mod tests {
    use super::*;
    use serde_json::json;

    fn policy() -> BoundaryPolicy {
        serde_yaml::from_str(
            r#"
version: 1
servers:
  filesystem:
    allow:
      - tools: ["read_file", "list_directory"]
        paths: ["./", "./docs/**"]
    deny:
      - tools: ["write_file", "delete_file"]
  shell:
    deny:
      - tools: ["*"]
"#,
        )
        .unwrap()
    }

    #[test]
    fn allows_read_only_file_inside_allowlist() {
        let decision = policy().decide(
            "filesystem",
            "read_file",
            Some(&json!({ "path": "./docs/readme.md" })),
        );
        assert_eq!(decision.action, Action::Allow);
        assert_eq!(decision.rule, "filesystem.allow[0]");
    }

    #[test]
    fn denies_take_precedence() {
        let decision = policy().decide(
            "filesystem",
            "write_file",
            Some(&json!({ "path": "./docs/readme.md" })),
        );
        assert_eq!(decision.action, Action::Deny);
        assert_eq!(decision.rule, "filesystem.deny[0]");
    }

    #[test]
    fn denies_shell_wildcard() {
        let decision = policy().decide("shell", "run", Some(&json!({ "cmd": "whoami" })));
        assert_eq!(decision.action, Action::Deny);
        assert_eq!(decision.rule, "shell.deny[0]");
    }

    #[test]
    fn denies_outside_allowed_paths() {
        let decision = policy().decide(
            "filesystem",
            "read_file",
            Some(&json!({ "path": "../secrets.env" })),
        );
        assert_eq!(decision.action, Action::Deny);
    }
}
