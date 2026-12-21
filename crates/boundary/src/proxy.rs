use std::{collections::HashMap, path::PathBuf, process::Stdio, sync::Arc};

use anyhow::{Context, Result};
use serde_json::Value;
use tokio::{
    io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::Mutex,
};

use crate::{
    audit::AuditStore,
    enforcement::{
        evaluate_client_message, inspect_upstream_response, request_id, ClientMessageAction,
        PendingRequest,
    },
    policy::BoundaryPolicy,
};

#[derive(Debug)]
pub struct ProxyOptions {
    pub server: String,
    pub config: PathBuf,
    pub audit_db: PathBuf,
    pub command: String,
    pub args: Vec<String>,
}

pub async fn run(options: ProxyOptions) -> Result<()> {
    let policy = BoundaryPolicy::load(&options.config)?;
    let audit = AuditStore::open(&options.audit_db)?;
    let mut child = Command::new(&options.command)
        .args(&options.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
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
    let status = child.wait().await?;
    anyhow::ensure!(status.success(), "upstream exited with {status}");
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

        match evaluate_client_message(&server, &policy, &audit, &request)? {
            ClientMessageAction::Block { error } => {
                if let Some(error) = error {
                    stdout
                        .write_all(serde_json::to_string(&error)?.as_bytes())
                        .await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                }
                continue;
            }
            ClientMessageAction::Forward {
                pending: Some(request),
            } => {
                let mut requests = pending.lock().await;
                anyhow::ensure!(
                    !requests.contains_key(&request.id),
                    "duplicate pending request ID"
                );
                requests.insert(request.id.clone(), request);
            }
            ClientMessageAction::Forward { pending: None } => {}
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
                let inspected =
                    inspect_upstream_response(&server, &policy, &audit, &request, &response)?;
                stdout
                    .write_all(serde_json::to_string(&inspected)?.as_bytes())
                    .await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        }

        stdout.write_all(line.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }

    Ok(())
}
