use std::path::{Component, Path};

use anyhow::{ensure, Context, Result};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RuleConfig")]
pub(super) struct Rule {
    pub(super) tools: Vec<String>,
    tool_matcher: GlobSet,
    paths: Option<GlobSet>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleConfig {
    tools: Vec<String>,
    paths: Option<Vec<String>>,
}

impl TryFrom<RuleConfig> for Rule {
    type Error = anyhow::Error;

    fn try_from(config: RuleConfig) -> Result<Self> {
        ensure!(!config.tools.is_empty(), "a rule needs at least one tool");
        let mut tools = GlobSetBuilder::new();
        for pattern in &config.tools {
            ensure!(!pattern.trim().is_empty(), "empty tool pattern");
            tools.add(Glob::new(pattern)?);
        }
        let paths = config
            .paths
            .map(|patterns| -> Result<_> {
                ensure!(
                    !patterns.is_empty(),
                    "omit paths or supply at least one pattern"
                );
                let mut builder = GlobSetBuilder::new();
                for pattern in patterns {
                    let pattern = normalize(&pattern).context("invalid path pattern")?;
                    builder.add(GlobBuilder::new(&pattern).literal_separator(true).build()?);
                }
                Ok(builder.build()?)
            })
            .transpose()?;
        Ok(Self {
            tools: config.tools,
            tool_matcher: tools.build()?,
            paths,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PathMatchMode {
    All,
    Any,
}

pub(super) fn matching_rule(
    rules: &[Rule],
    tool: &str,
    arguments: Option<&Value>,
    mode: PathMatchMode,
) -> Option<(usize, String)> {
    let mut paths = None;
    rules.iter().enumerate().find_map(|(index, rule)| {
        if !rule.tool_matcher.is_match(tool) {
            return None;
        }
        let Some(matcher) = &rule.paths else {
            return Some((index, format!("tool '{tool}' matched")));
        };

        let paths = paths.get_or_insert_with(|| extract_paths(arguments));
        let matched = match (mode, paths) {
            // An unparseable path cannot establish that a deny rule is inapplicable.
            (PathMatchMode::Any, None) => true,
            (PathMatchMode::All, None) => false,
            (PathMatchMode::Any, Some(paths)) => paths.iter().any(|path| matcher.is_match(path)),
            (PathMatchMode::All, Some(paths)) => {
                !paths.is_empty() && paths.iter().all(|path| matcher.is_match(path))
            }
        };
        matched.then(|| (index, format!("tool '{tool}' matched path rule")))
    })
}

fn extract_paths(value: Option<&Value>) -> Option<Vec<String>> {
    let mut paths = Vec::new();
    if let Some(value) = value {
        collect_paths(value, &mut paths)?;
    }
    Some(paths)
}

fn collect_paths(value: &Value, paths: &mut Vec<String>) -> Option<()> {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if matches!(
                    key.as_str(),
                    "path" | "paths" | "file" | "directory" | "root" | "source" | "target"
                ) {
                    if let Value::Array(items) = value {
                        if items.is_empty() {
                            return None;
                        }
                        for item in items {
                            paths.push(normalize(item.as_str()?)?);
                        }
                    } else {
                        paths.push(normalize(value.as_str()?)?);
                    }
                } else {
                    collect_paths(value, paths)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_paths(item, paths)?;
            }
        }
        _ => {}
    }
    Some(())
}

// Apply the same lexical normalization to patterns and arguments. Only **
// spans directory separators. File resolution remains the upstream's job.
fn normalize(path: &str) -> Option<String> {
    if path.trim().is_empty() || path.contains('\0') {
        return None;
    }
    let source = Path::new(path);
    let mut parts = Vec::new();
    for component in source.components() {
        match component {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(part) => parts.push(part.to_str()?),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Prefix(prefix) => parts.push(prefix.as_os_str().to_str()?),
        }
    }

    if source.is_absolute() && !matches!(source.components().next(), Some(Component::Prefix(_))) {
        Some(format!("/{}", parts.join("/")))
    } else if parts.is_empty() {
        Some(".".to_owned())
    } else {
        Some(parts.join("/"))
    }
}
