use serde_json::json;

use super::*;

fn policy() -> BoundaryPolicy {
    BoundaryPolicy::parse(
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

#[test]
fn denies_traversal_out_of_allowed_path() {
    let decision = policy().decide(
        "filesystem",
        "read_file",
        Some(&json!({ "path": "./docs/../.env" })),
    );
    assert_eq!(decision.action, Action::Deny);
}

#[test]
fn denies_when_any_requested_path_is_outside_allowlist() {
    let decision = policy().decide(
        "filesystem",
        "read_file",
        Some(&json!({ "paths": ["./docs/readme.md", "./.env"] })),
    );
    assert_eq!(decision.action, Action::Deny);
}

#[test]
fn validates_read_only_filesystem_policy_by_server() {
    assert!(policy().has_read_only_filesystem_policy("filesystem"));
    assert!(!policy().has_read_only_filesystem_policy("missing"));
}

#[test]
fn rejects_filesystem_policy_that_allows_write_tools() {
    let policy = BoundaryPolicy::parse(
        r#"
version: 1
servers:
  filesystem:
    allow:
      - tools: ["read_file", "write_file"]
        paths: ["./"]
    deny:
      - tools: ["delete_file"]
"#,
    )
    .unwrap();

    assert!(!policy.has_read_only_filesystem_policy("filesystem"));
}

#[test]
fn rejects_ambiguous_policy_documents() {
    for config in [
        "version: 2",
        "version: 1\n---\nversion: 1",
        "version: 1\nservers:\n  files: {}\n  files: {}",
        "version: 1\nservers:\n  files: { deny: [], deny: [] }",
        "version: 1\nservers:\n  files: { <<: { allow: [] } }",
        "version: 1\nservers:\n  files: !unsupported {}",
    ] {
        assert!(BoundaryPolicy::parse(config).is_err(), "{config}");
    }
}

#[test]
fn rejects_mistyped_rules_during_policy_loading() {
    for rule in [
        r#"{ tools: [read_file], path: [docs] }"#,
        r#"{ tools: [read_file], paths: [] }"#,
        r#"{ tools: [read_file], paths: ["docs/["] }"#,
        r#"{ tools: ["["] }"#,
        r#"{ tools: [] }"#,
    ] {
        let config = format!("version: 1\nservers:\n  files:\n    deny:\n      - {rule}\n");
        assert!(BoundaryPolicy::parse(&config).is_err(), "{rule}");
    }
}

#[test]
fn distinguishes_filename_globs_from_recursive_paths() {
    let policy = BoundaryPolicy::parse(
        r#"
version: 1
servers:
  files:
    allow:
      - tools: ["read_*"]
        paths: ["./docs/*.md", "notes/**"]
    deny:
      - tools: ["read_*"]
        paths: ["docs/draft*.md"]
"#,
    )
    .unwrap();
    for (path, expected) in [
        ("docs/start.md", Action::Allow),
        ("docs/draft2.md", Action::Deny),
        ("docs/sub/start.md", Action::Deny),
        ("notes/sub/start.md", Action::Allow),
    ] {
        assert_eq!(
            policy
                .decide("files", "read_file", Some(&json!({"path": path})))
                .action,
            expected,
            "{path}"
        );
    }
}

#[test]
fn path_allowlist_requires_every_entry_to_be_a_path() {
    for args in [
        json!({"paths": ["docs/report.md", 7]}),
        json!({"file": ""}),
        json!({"path": ["docs/a.md", null]}),
    ] {
        assert_eq!(
            policy()
                .decide("filesystem", "read_file", Some(&args))
                .action,
            Action::Deny
        );
    }
}
