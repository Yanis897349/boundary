#![cfg(unix)]

use std::{path::Path, process::Stdio, time::Duration};

use tempfile::tempdir;
use tokio::{process::Command, time::timeout};

#[tokio::test]
async fn exits_when_the_upstream_fails_with_client_input_still_open() {
    let dir = tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_boundary"))
        .args(["proxy", "--server", "malicious", "--config"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../boundary.yaml"))
        .arg("--audit-db")
        .arg(dir.path().join("audit.sqlite"))
        .args(["--command", "false"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let _client = child.stdin.take().unwrap();
    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("proxy still waiting on client stdin")
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("upstream exited"));
}
