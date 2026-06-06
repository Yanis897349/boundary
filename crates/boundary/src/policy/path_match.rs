use std::path::{Component, Path};

use anyhow::Result;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde_json::Value;

use super::Rule;

#[derive(Debug, Clone, Copy)]
pub(super) enum PathMatchMode {
    All,
    Any,
}

pub(super) fn matching_rule(
    rules: &[Rule],
    tool: &str,
    arguments: Option<&Value>,
    path_match_mode: PathMatchMode,
) -> Option<(usize, String)> {
    rules.iter().enumerate().find_map(|(index, rule)| {
        if !tool_matches(&rule.tools, tool) {
            return None;
        }

        if rule.paths.is_empty() {
            return Some((index, format!("tool '{tool}' matched")));
        }

        let paths = extract_paths(arguments)
            .into_iter()
            .map(|path| normalize_policy_path(&path))
            .collect::<Option<Vec<_>>>()?;
        if paths.is_empty() {
            return None;
        }

        let globset = build_globset(&rule.paths).ok()?;
        let matched = match path_match_mode {
            PathMatchMode::All => paths.iter().all(|path| globset.is_match(path)),
            PathMatchMode::Any => paths.iter().any(|path| globset.is_match(path)),
        };
        if matched {
            Some((index, format!("tool '{tool}' matched path rule")))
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
        let normalized_pattern =
            normalize_policy_pattern(pattern).unwrap_or_else(|| pattern.to_string());
        builder.add(Glob::new(&normalized_pattern)?);
    }
    Ok(builder.build()?)
}

fn normalize_policy_pattern(pattern: &str) -> Option<String> {
    let wildcard_index = pattern.find(['*', '?', '[', '{']);
    if let Some(index) = wildcard_index {
        let (prefix, suffix) = pattern.split_at(index);
        let normalized_prefix = normalize_policy_path(prefix)?;
        if normalized_prefix == "." {
            Some(suffix.trim_start_matches('/').to_string())
        } else {
            Some(format!(
                "{}/{}",
                normalized_prefix,
                suffix.trim_start_matches('/')
            ))
        }
    } else {
        normalize_policy_path(pattern)
    }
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

fn normalize_policy_path(path: &str) -> Option<String> {
    let mut parts = Vec::new();
    let source = Path::new(path);

    for component in source.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_string_lossy().to_string()),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => {
                parts.push(component.as_os_str().to_string_lossy().to_string());
            }
        }
    }

    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}
