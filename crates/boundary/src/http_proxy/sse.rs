use super::{
    inspect_upstream_response, response_id, take_stored_pending_response, AppState, PendingRequest,
    MAX_MESSAGE_BYTES,
};
use anyhow::{ensure, Context, Result};
use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::Value;

pub(super) fn inspect_sse_stream(
    state: AppState,
    session_id: Option<String>,
    mut pending: Option<PendingRequest>,
    upstream: reqwest::Response,
) -> impl Stream<Item = Result<Bytes>> {
    async_stream::try_stream! {
        let mut stream = upstream.bytes_stream();
        let mut decoder = EventDecoder::default();
        while let Some(chunk) = stream.next().await {
            for &byte in chunk?.iter() {
                if let Some(event) = decoder.push(byte)? {
                    let output = inspect_sse_event(&state, session_id.as_deref(), &mut pending, &event).await?;
                    yield Bytes::from(output);
                }
            }
        }
        // Per the SSE grammar, EOF does not dispatch an incomplete event.
    }
}

// Decode UTF-8 only after a blank line. A network chunk can split a code
// point, a CRLF pair or any field, and can contain several complete events.
#[derive(Default)]
struct EventDecoder {
    bytes: Vec<u8>,
    after_cr: bool,
}

impl EventDecoder {
    fn push(&mut self, byte: u8) -> Result<Option<String>> {
        let after_cr = self.after_cr;
        self.after_cr = byte == b'\r';
        if after_cr && byte == b'\n' {
            return Ok(None);
        }
        let byte = if self.after_cr { b'\n' } else { byte };
        if byte == b'\n' && (self.bytes.is_empty() || self.bytes.ends_with(b"\n")) {
            return Ok(Some(String::from_utf8(std::mem::take(&mut self.bytes))?));
        }
        ensure!(self.bytes.len() < MAX_MESSAGE_BYTES, "SSE event too large");
        self.bytes.push(byte);
        Ok(None)
    }
}

async fn inspect_sse_event(
    state: &AppState,
    session_id: Option<&str>,
    pending: &mut Option<PendingRequest>,
    event: &str,
) -> Result<String> {
    let data = event
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim_start)
        .collect::<Vec<_>>()
        .join("\n");

    if data.is_empty() {
        return Ok(format!("{event}\n"));
    }

    let response: Value = serde_json::from_str(&data).context("invalid JSON in MCP event")?;
    let request = if pending
        .as_ref()
        .is_some_and(|request| response_id(&response).as_ref() == Some(&request.id))
    {
        pending.take()
    } else {
        take_stored_pending_response(state, session_id, &response).await
    };
    let Some(request) = request else {
        anyhow::ensure!(
            response_id(&response).is_none(),
            "unmatched JSON-RPC response"
        );
        return Ok(format!("{event}\n"));
    };

    let inspected = inspect_upstream_response(
        &state.server,
        &state.policy,
        &state.audit,
        &request,
        &response,
    )?;
    let mut output = event
        .lines()
        .filter(|line| !line.starts_with("data:"))
        .map(str::to_string)
        .collect::<Vec<_>>();
    output.push(format!("data: {}", serde_json::to_string(&inspected)?));
    Ok(format!("{}\n\n", output.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_utf8_across_chunks_and_all_event_line_endings() {
        let mut decoder = EventDecoder::default();
        let mut events = Vec::new();
        for byte in "id: 5\r\ndata: 北京\r\n\r\ndata: café\n\ndata: 🚲\r\r".bytes() {
            if let Some(event) = decoder.push(byte).unwrap() {
                events.push(event);
            }
        }
        assert_eq!(
            events,
            ["id: 5\ndata: 北京\n", "data: café\n", "data: 🚲\n"]
        );
    }

    #[test]
    fn rejects_overlong_or_invalid_utf8_events() {
        let mut decoder = EventDecoder {
            bytes: vec![b'x'; MAX_MESSAGE_BYTES],
            after_cr: false,
        };
        assert!(decoder.push(b'y').is_err());

        let mut decoder = EventDecoder::default();
        decoder.push(0xff).unwrap();
        decoder.push(b'\n').unwrap();
        assert!(decoder.push(b'\n').is_err());
    }
}
