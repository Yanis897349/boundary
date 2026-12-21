mod sse;

use sse::inspect_sse_stream;
use std::time::{Duration, Instant};
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use futures_util::Stream;
use reqwest::Url;
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::{
    audit::AuditStore,
    enforcement::{
        evaluate_client_message, inspect_upstream_response, response_id, ClientMessageAction,
        PendingRequest, MAX_MESSAGE_BYTES, MAX_PENDING,
    },
    policy::BoundaryPolicy,
};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

#[derive(Debug)]
pub struct HttpProxyOptions {
    pub server: String,
    pub config: PathBuf,
    pub audit_db: PathBuf,
    pub listen: SocketAddr,
    pub endpoint: String,
    pub upstream: String,
    pub allow_origins: Vec<String>,
}

#[derive(Clone)]
struct AppState {
    server: String,
    policy: BoundaryPolicy,
    audit: AuditStore,
    upstream: String,
    client: reqwest::Client,
    allow_origins: Arc<Vec<String>>,
    pending: Arc<Mutex<HashMap<PendingKey, (Instant, PendingRequest)>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PendingKey {
    session_id: Option<String>,
    request_id: String,
}

pub async fn run(options: HttpProxyOptions) -> Result<()> {
    let policy = BoundaryPolicy::load(&options.config)?;
    let audit = AuditStore::open(&options.audit_db)?;
    let upstream = Url::parse(&options.upstream).context("invalid upstream URL")?;
    anyhow::ensure!(
        matches!(upstream.scheme(), "http" | "https"),
        "expected HTTP(S) upstream"
    );

    let state = AppState {
        server: options.server,
        policy,
        audit,
        upstream: options.upstream,
        client: reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        allow_origins: Arc::new(options.allow_origins),
        pending: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = router(state, &options.endpoint)?;
    let listener = tokio::net::TcpListener::bind(options.listen).await?;

    tracing::info!(
        listen = %listener.local_addr()?,
        endpoint = %options.endpoint,
        "Boundary HTTP MCP proxy listening"
    );

    axum::serve(listener, app).await?;
    Ok(())
}

fn router(state: AppState, endpoint: &str) -> Result<Router> {
    if !endpoint.starts_with('/') {
        anyhow::bail!("HTTP MCP endpoint must start with '/'");
    }

    Ok(Router::new()
        .route(endpoint, post(post_mcp).get(get_mcp).delete(delete_mcp))
        .fallback(not_found)
        .with_state(state))
}

async fn post_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, HttpError> {
    validate_origin(&state, &headers)?;
    validate_protocol_version(&headers)?;
    require_accept(&headers, &["application/json", "text/event-stream"])?;

    let message: Value = serde_json::from_slice(&body)
        .map_err(|_| HttpError::bad_request("request body must be valid JSON-RPC JSON"))?;
    let action = evaluate_client_message(&state.server, &state.policy, &state.audit, &message)
        .map_err(HttpError::internal)?;

    match action {
        ClientMessageAction::Block { error: Some(error) } => {
            json_response(StatusCode::OK, &headers, &error)
        }
        ClientMessageAction::Block { error: None } => {
            empty_response(StatusCode::ACCEPTED, &HeaderMap::new())
        }
        ClientMessageAction::Forward { pending } => {
            forward_post(state, headers, body, pending).await
        }
    }
}

async fn get_mcp(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, HttpError> {
    validate_origin(&state, &headers)?;
    validate_protocol_version(&headers)?;
    require_accept(&headers, &["text/event-stream"])?;

    let upstream = copy_request_headers(state.client.get(&state.upstream), &headers)
        .send()
        .await
        .map_err(HttpError::bad_gateway)?;
    let status = status_code(upstream.status())?;
    let content_type = content_type(&upstream);

    if content_type.contains("text/event-stream") {
        let response_headers = upstream.headers().clone();
        let session_id = session_id(&headers).or_else(|| session_id(&response_headers));
        let stream = inspect_sse_stream(state, session_id, None, upstream);
        stream_response(status, &response_headers, stream)
    } else {
        bytes_response(status, upstream).await
    }
}

async fn delete_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    validate_origin(&state, &headers)?;
    validate_protocol_version(&headers)?;

    let upstream = copy_request_headers(state.client.delete(&state.upstream), &headers)
        .send()
        .await
        .map_err(HttpError::bad_gateway)?;
    if upstream.status().is_success() {
        if let Some(session) = session_id(&headers) {
            state
                .pending
                .lock()
                .await
                .retain(|key, _| key.session_id.as_ref() != Some(&session));
        }
    }
    bytes_response(status_code(upstream.status())?, upstream).await
}

async fn not_found() -> impl IntoResponse {
    HttpError::new(StatusCode::NOT_FOUND, "MCP endpoint not found")
}

async fn forward_post(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    pending: Option<PendingRequest>,
) -> Result<Response, HttpError> {
    let upstream = copy_request_headers(state.client.post(&state.upstream), &headers)
        .body(body)
        .send()
        .await
        .map_err(HttpError::bad_gateway)?;
    let status = status_code(upstream.status())?;
    let response_headers = upstream.headers().clone();
    let content_type = content_type(&upstream);

    if content_type.contains("text/event-stream") {
        let session_id = session_id(&headers).or_else(|| session_id(&response_headers));
        let stream = inspect_sse_stream(state, session_id, pending, upstream);
        return stream_response(status, &response_headers, stream);
    }

    let bytes = bounded_body(upstream).await?;
    if pending.is_none() && status.is_success() {
        return empty_response(StatusCode::ACCEPTED, &response_headers);
    }

    let Some(pending) = pending else {
        return raw_response(status, &response_headers, Body::from(bytes));
    };

    if !status.is_success() {
        return raw_response(status, &response_headers, Body::from(bytes));
    }
    if status == StatusCode::ACCEPTED && bytes.is_empty() {
        store_pending_response(
            &state,
            session_id(&headers).or_else(|| session_id(&response_headers)),
            pending,
        )
        .await?;
        return empty_response(status, &response_headers);
    }
    let response: Value = serde_json::from_slice(&bytes)
        .map_err(|_| HttpError::bad_gateway("invalid JSON-RPC response"))?;
    if response_id(&response).as_ref() != Some(&pending.id) {
        return Err(HttpError::bad_gateway("unexpected JSON-RPC response ID"));
    }
    let inspected = inspect_upstream_response(
        &state.server,
        &state.policy,
        &state.audit,
        &pending,
        &response,
    )
    .map_err(HttpError::internal)?;
    json_response(status, &response_headers, &inspected)
}

const PENDING_LIFETIME: Duration = Duration::from_secs(300);

async fn store_pending_response(
    state: &AppState,
    session_id: Option<String>,
    pending: PendingRequest,
) -> Result<(), HttpError> {
    let key = PendingKey {
        session_id,
        request_id: pending.id.clone(),
    };
    let mut requests = state.pending.lock().await;
    requests.retain(|_, (created, _)| created.elapsed() < PENDING_LIFETIME);
    if requests.len() >= MAX_PENDING || requests.contains_key(&key) {
        return Err(HttpError::bad_gateway("cannot track pending response"));
    }
    requests.insert(key, (Instant::now(), pending));
    Ok(())
}

async fn take_stored_pending_response(
    state: &AppState,
    session_id: Option<&str>,
    response: &Value,
) -> Option<PendingRequest> {
    let key = PendingKey {
        session_id: session_id.map(str::to_string),
        request_id: response_id(response)?,
    };
    let (created, request) = state.pending.lock().await.remove(&key)?;
    (created.elapsed() < PENDING_LIFETIME).then_some(request)
}

async fn bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, HttpError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(HttpError::bad_gateway)? {
        if bytes.len() + chunk.len() > MAX_MESSAGE_BYTES {
            return Err(HttpError::bad_gateway("upstream response too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn validate_origin(state: &AppState, headers: &HeaderMap) -> Result<(), HttpError> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return Ok(());
    };
    if origins.next().is_some() {
        return Err(HttpError::forbidden("expected one Origin header"));
    }
    let origin = origin
        .to_str()
        .map_err(|_| HttpError::forbidden("invalid Origin header"))?;
    let valid = Url::parse(origin).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == origin
    });
    if valid
        && (state.allow_origins.iter().any(|allowed| allowed == origin)
            || crate::is_local_http_url(origin))
    {
        Ok(())
    } else {
        Err(HttpError::forbidden("Origin is not allowed"))
    }
}

fn validate_protocol_version(headers: &HeaderMap) -> Result<(), HttpError> {
    let Some(version) = headers.get("mcp-protocol-version") else {
        return Ok(());
    };
    let version = version
        .to_str()
        .map_err(|_| HttpError::bad_request("invalid MCP-Protocol-Version header"))?;
    if SUPPORTED_PROTOCOL_VERSIONS.contains(&version) {
        Ok(())
    } else {
        Err(HttpError::bad_request("unsupported MCP protocol version"))
    }
}

fn require_accept(headers: &HeaderMap, required: &[&str]) -> Result<(), HttpError> {
    if required
        .iter()
        .all(|content_type| header_accepts(headers, content_type))
    {
        Ok(())
    } else {
        Err(HttpError::new(
            StatusCode::NOT_ACCEPTABLE,
            "Accept header does not include required MCP content types",
        ))
    }
}

fn header_accepts(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|value| value.split(';').next().unwrap_or("").trim())
        .any(|value| value.eq_ignore_ascii_case(expected) || value == "*/*")
}

fn copy_request_headers(
    mut request: reqwest::RequestBuilder,
    headers: &HeaderMap,
) -> reqwest::RequestBuilder {
    for name in [
        "mcp-session-id",
        "mcp-protocol-version",
        "last-event-id",
        "authorization",
        "accept",
        "content-type",
    ] {
        if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
            request = request.header(name, value);
        }
    }
    request
}

fn copy_response_headers(response: &mut Response, headers: &HeaderMap) {
    for name in ["mcp-session-id", "mcp-protocol-version", "content-type"] {
        if let Some(value) = headers.get(name).and_then(valid_header_value) {
            response.headers_mut().insert(name, value);
        }
    }
}

fn session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn valid_header_value(value: &HeaderValue) -> Option<HeaderValue> {
    value.to_str().ok()?;
    Some(value.clone())
}

fn content_type(response: &reqwest::Response) -> String {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn status_code(status: reqwest::StatusCode) -> Result<StatusCode, HttpError> {
    StatusCode::from_u16(status.as_u16()).map_err(HttpError::internal)
}

async fn bytes_response(
    status: StatusCode,
    upstream: reqwest::Response,
) -> Result<Response, HttpError> {
    let headers = upstream.headers().clone();
    let bytes = bounded_body(upstream).await?;
    raw_response(status, &headers, Body::from(bytes))
}

fn stream_response(
    status: StatusCode,
    headers: &HeaderMap,
    stream: impl Stream<Item = Result<Bytes, anyhow::Error>> + Send + 'static,
) -> Result<Response, HttpError> {
    raw_response(status, headers, Body::from_stream(stream))
}

fn json_response(
    status: StatusCode,
    headers: &HeaderMap,
    value: &Value,
) -> Result<Response, HttpError> {
    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(value).map_err(HttpError::internal)?,
        ))
        .map_err(HttpError::internal)?;
    copy_response_headers(&mut response, headers);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

fn empty_response(status: StatusCode, headers: &HeaderMap) -> Result<Response, HttpError> {
    raw_response(status, headers, Body::empty())
}

fn raw_response(
    status: StatusCode,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, HttpError> {
    let mut response = Response::builder()
        .status(status)
        .body(body)
        .map_err(HttpError::internal)?;
    copy_response_headers(&mut response, headers);
    Ok(response)
}

#[derive(Debug)]
struct HttpError {
    status: StatusCode,
    message: String,
}

impl HttpError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    fn bad_gateway(error: impl std::fmt::Display) -> Self {
        tracing::warn!(%error, "upstream request failed");
        Self::new(StatusCode::BAD_GATEWAY, "upstream request failed")
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "proxy error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "proxy error")
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.message });
        (
            self.status,
            [(header::CONTENT_TYPE, "application/json")],
            Body::from(body.to_string()),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests;
