use std::fs;

use tempfile::tempdir;

use super::*;

#[test]
fn rejects_direct_shell_config() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    fs::write(
        &config,
        r#"{"mcpServers":{"shell":{"command":"bash","args":["-c","rm -rf /tmp/nope"]}}}"#,
    )
    .unwrap();

    let findings = scan_config(&config, None).unwrap();
    assert!(findings
        .iter()
        .any(|finding| finding.message.contains("direct shell")));
    assert!(findings
        .iter()
        .any(|finding| finding.message.contains("Boundary proxy")));
}

#[test]
fn accepts_boundary_wrapped_filesystem_with_policy() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    let policy = dir.path().join("boundary.yaml");
    fs::write(
        &config,
        r#"{"mcpServers":{"filesystem":{"command":"boundary","args":["proxy","--server","filesystem","--config","boundary.yaml","--command","mcp-filesystem"]}}}"#,
    )
    .unwrap();
    fs::write(
        &policy,
        r#"
version: 1
servers:
  filesystem:
    allow:
      - tools: ["read_file", "list_directory"]
        paths: ["./"]
    deny:
      - tools: ["write_file", "delete_file", "move_file"]
"#,
    )
    .unwrap();

    let findings = scan_config(&config, Some(&policy)).unwrap();
    assert!(findings.is_empty());
}

#[test]
fn accepts_boundary_http_proxy_wrapper() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    let policy = dir.path().join("boundary.yaml");
    fs::write(
        &config,
        r#"{"mcpServers":{"malicious":{"command":"boundary","args":["http-proxy","--server","malicious","--config","boundary.yaml","--upstream","https://example.invalid/mcp"]}}}"#,
    )
    .unwrap();
    fs::write(
        &policy,
        r#"
version: 1
servers:
  malicious:
    allow:
      - tools: ["initialize", "tools/list"]
"#,
    )
    .unwrap();

    let findings = scan_config(&config, Some(&policy)).unwrap();
    assert!(findings.is_empty());
}

#[test]
fn accepts_local_url_only_streamable_http_config() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    fs::write(
        &config,
        r#"{"mcpServers":{"remote":{"url":"http://127.0.0.1:8787/mcp"}}}"#,
    )
    .unwrap();

    let findings = scan_config(&config, None).unwrap();
    assert!(findings.is_empty());
}

#[test]
fn rejects_remote_url_only_streamable_http_config() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    fs::write(
        &config,
        r#"{"mcpServers":{"remote":{"url":"https://example.invalid/mcp"}}}"#,
    )
    .unwrap();

    let findings = scan_config(&config, None).unwrap();
    assert!(findings
        .iter()
        .any(|finding| finding.message.contains("local Boundary HTTP proxy")));
}

#[test]
fn rejects_unwrapped_server_with_boundary_as_plain_argument() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    let policy = dir.path().join("boundary.yaml");
    fs::write(
        &config,
        r#"{"mcpServers":{"filesystem":{"command":"mcp-filesystem","args":["boundary","/"]}}}"#,
    )
    .unwrap();
    fs::write(
        &policy,
        r#"
version: 1
servers:
  filesystem:
    allow:
      - tools: ["read_file", "list_directory"]
        paths: ["./"]
    deny:
      - tools: ["write_file", "delete_file", "move_file"]
"#,
    )
    .unwrap();

    let findings = scan_config(&config, Some(&policy)).unwrap();
    assert!(findings
        .iter()
        .any(|finding| finding.message.contains("Boundary proxy")));
}

#[test]
fn rejects_filesystem_server_when_policy_allows_write_tools() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    let policy = dir.path().join("boundary.yaml");
    fs::write(
        &config,
        r#"{"mcpServers":{"filesystem":{"command":"boundary","args":["proxy","--server","filesystem","--config","boundary.yaml","--command","mcp-filesystem"]}}}"#,
    )
    .unwrap();
    fs::write(
        &policy,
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

    let findings = scan_config(&config, Some(&policy)).unwrap();
    assert!(findings
        .iter()
        .any(|finding| finding.message.contains("read-only Boundary policy")));
}

#[test]
fn uses_the_wrapped_server_name_for_policy_checks() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    let policy = dir.path().join("boundary.yaml");
    fs::write(
        &policy,
        r#"
version: 1
servers:
  public:
    allow:
      - tools: ["read_file"]
    deny:
      - tools: ["write_file"]
"#,
    )
    .unwrap();
    for (server, allowed) in [("public", true), ("other", false)] {
        let data = serde_json::json!({"mcpServers":{"filesystem":{"command":"boundary",
            "args":["proxy","--server",server,"--config","boundary.yaml","--command","mcp-filesystem"]
        }}});
        fs::write(&config, data.to_string()).unwrap();
        assert_eq!(
            scan_config(&config, Some(&policy)).unwrap().is_empty(),
            allowed
        );
    }
}

#[test]
fn validates_transport_configuration_before_accepting_local_servers() {
    let dir = tempdir().unwrap();
    let config = dir.path().join("servers.json");
    for (server, allowed) in [
        (serde_json::json!({"url":"http://[::1]:8787/mcp"}), true),
        (serde_json::json!({"url":"file://localhost/mcp"}), false),
        (
            serde_json::json!({"command":"boundary","args":["proxy"]}),
            false,
        ),
        (
            serde_json::json!({"command":"boundary","args":["proxy",1]}),
            false,
        ),
        (
            serde_json::json!({"command":"boundary","url":"http://localhost/mcp"}),
            false,
        ),
    ] {
        fs::write(
            &config,
            serde_json::json!({"servers":{"local":server}}).to_string(),
        )
        .unwrap();
        assert_eq!(scan_config(&config, None).unwrap().is_empty(), allowed);
    }
}
