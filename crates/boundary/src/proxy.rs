use std::{collections::HashMap, path::PathBuf, process::Stdio};

use anyhow::{ensure, Context, Result};
use futures_util::StreamExt;
use serde_json::Value;
use tokio::{
    io::{self, AsyncWrite, AsyncWriteExt},
    process::{ChildStdin, ChildStdout, Command},
    sync::Mutex,
};
use tokio_util::codec::{FramedRead, LinesCodec};

use crate::{
    audit::AuditStore,
    enforcement::{
        evaluate_client_message, inspect_upstream_response, response_id, ClientMessageAction,
        PendingRequest, MAX_MESSAGE_BYTES, MAX_PENDING,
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

struct Session {
    server: String,
    policy: BoundaryPolicy,
    audit: AuditStore,
    pending: Mutex<HashMap<String, PendingRequest>>,
    client: Mutex<io::Stdout>,
}

pub async fn run(options: ProxyOptions) -> Result<()> {
    let session = Session {
        server: options.server,
        policy: BoundaryPolicy::load(&options.config)?,
        audit: AuditStore::open(&options.audit_db)?,
        pending: Mutex::default(),
        client: Mutex::new(io::stdout()),
    };
    let mut child = Command::new(&options.command)
        .args(&options.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn upstream command '{}'", options.command))?;

    let input = child.stdin.take().context("upstream stdin unavailable")?;
    let output = child.stdout.take().context("upstream stdout unavailable")?;
    tokio::try_join!(
        session.forward_requests(input),
        session.forward_responses(output)
    )?;
    let status = child.wait().await?;
    ensure!(status.success(), "upstream exited with {status}");
    ensure!(
        session.pending.lock().await.is_empty(),
        "upstream closed with outstanding requests"
    );
    Ok(())
}

impl Session {
    async fn forward_requests(&self, mut upstream: ChildStdin) -> Result<()> {
        let mut lines = FramedRead::new(
            io::stdin(),
            LinesCodec::new_with_max_length(MAX_MESSAGE_BYTES),
        );
        while let Some(line) = lines.next().await {
            let line = line?;
            let Ok(request) = serde_json::from_str::<Value>(&line) else {
                self.reply(&serde_json::json!({"jsonrpc":"2.0", "id":null,
                    "error":{"code":-32700,"message":"Parse error"}}))
                    .await?;
                continue;
            };
            match evaluate_client_message(&self.server, &self.policy, &self.audit, &request)? {
                ClientMessageAction::Block { error } => {
                    if let Some(error) = error {
                        self.reply(&error).await?;
                    }
                    continue;
                }
                ClientMessageAction::Forward {
                    pending: Some(request),
                } => {
                    let mut requests = self.pending.lock().await;
                    ensure!(
                        requests.len() < MAX_PENDING,
                        "too many outstanding requests"
                    );
                    ensure!(
                        !requests.contains_key(&request.id),
                        "duplicate pending request ID"
                    );
                    requests.insert(request.id.clone(), request);
                }
                ClientMessageAction::Forward { pending: None } => {}
            }
            write_message(&mut upstream, &request).await?;
        }
        Ok(())
    }

    async fn forward_responses(&self, upstream: ChildStdout) -> Result<()> {
        let mut lines =
            FramedRead::new(upstream, LinesCodec::new_with_max_length(MAX_MESSAGE_BYTES));
        while let Some(line) = lines.next().await {
            let response: Value =
                serde_json::from_str(&line?).context("invalid JSON from upstream")?;
            if let Some(id) = response_id(&response) {
                let request = self
                    .pending
                    .lock()
                    .await
                    .remove(&id)
                    .context("unmatched JSON-RPC response")?;
                let inspected = inspect_upstream_response(
                    &self.server,
                    &self.policy,
                    &self.audit,
                    &request,
                    &response,
                )?;
                self.reply(&inspected).await?;
            } else {
                // A server-initiated request may use the same ID as a client request.
                ensure!(
                    response.get("method").is_some_and(Value::is_string),
                    "invalid upstream message"
                );
                self.reply(&response).await?;
            }
        }
        Ok(())
    }

    async fn reply(&self, message: &Value) -> Result<()> {
        // Denials and upstream responses share one writer through the newline.
        write_message(&mut *self.client.lock().await, message).await
    }
}

async fn write_message(writer: &mut (impl AsyncWrite + Unpin), message: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}
