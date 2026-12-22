//! Decode one correlated response, even on an SSE connection that stays open.
use super::{MCP_PROTOCOL_LATEST, MCP_PROTOCOL_LEGACY, RpcFailure, supports_version, upstream};
use cobordum_domain::error::DomainResult;
use serde_json::Value;

pub(super) async fn read_reply(
    mut response: reqwest::Response,
    id: Option<u64>,
    remaining: &mut usize,
    method: &str,
) -> Result<Value, RpcFailure> {
    let status = response.status();
    if !status.is_success() {
        // Never surface remote error bodies or request URLs to model history.
        let error = upstream(format!("MCP server HTTP {status}"));
        let probe = method == "server/discover";
        let rejected = match status.as_u16() {
            400 | 404 | 405 => true,
            // Servers of the Rust SDK answer 422 before `initialize`.
            401 | 403 | 408 | 429 => false,
            code => probe && (400..500).contains(&code),
        };
        if rejected && let Some(id) = id {
            // Legacy servers can reject a discovery probe with an empty
            // body. A write requires evidence that dispatch was rejected.
            let bytes =
                crate::ssrf_http::read_bounded_response(response, (*remaining).min(16 * 1024))
                    .await
                    .map_err(|_| upstream("MCP error response unreadable or too large"))?;
            *remaining -= bytes.len();
            if let Ok(frame) = serde_json::from_slice::<Value>(&bytes)
                && frame.get("jsonrpc").is_some()
                // Servers built with the TypeScript SDK reject the probe with
                // a null ID. Repeating a read-only request is harmless.
                && (!probe || frame["id"] == id)
            {
                validate_reply(frame, id, method)?;
            } else if probe {
                return Err(RpcFailure::Unsupported(error));
            }
        }
        return Err(RpcFailure::Fatal(error));
    }
    let is_sse = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|header| header.to_str().ok())
        .and_then(|mime| mime.split(';').next())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("text/event-stream"));
    let over_limit = || upstream("MCP response exceeded the cumulative byte limit");
    if response
        .content_length()
        .is_some_and(|len| len > *remaining as u64)
    {
        return Err(over_limit().into());
    }
    let mut buffer = Vec::new();
    let mut stream = EventStream::default();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| upstream(error.without_url().to_string()))?
    {
        *remaining = remaining.checked_sub(chunk.len()).ok_or_else(over_limit)?;
        let Some(id) = id else {
            return Err(upstream("MCP notification unexpectedly returned a body").into());
        };
        if is_sse {
            if let Some(frame) = stream.push(&chunk, id)? {
                return validate_reply(frame, id, method);
            }
        } else {
            buffer.extend_from_slice(&chunk);
        }
    }
    let Some(id) = id else {
        return Ok(Value::Null);
    };
    if is_sse {
        // Also accept a complete final JSON event without a trailing blank line.
        let frame = stream
            .push(b"\n\n", id)?
            .ok_or_else(|| upstream("MCP SSE stream ended without a matching response"))?;
        return validate_reply(frame, id, method);
    }
    let frame = serde_json::from_slice::<Value>(&buffer)
        .map_err(|_| upstream("invalid MCP JSON response"))?;
    validate_reply(frame, id, method)
}

fn validate_reply(mut frame: Value, id: u64, method: &str) -> Result<Value, RpcFailure> {
    let invalid = || upstream("invalid or uncorrelated MCP JSON-RPC response");
    if frame["jsonrpc"] != "2.0"
        || frame["id"].as_u64() != Some(id)
        || frame.get("method").is_some()
    {
        return Err(invalid().into());
    }
    match (frame.get("result"), frame.get("error")) {
        (Some(result), None)
            if result.is_object()
                && result
                    .get("resultType")
                    .is_none_or(|value| value == "complete") =>
        {
            Ok(frame["result"].take())
        }
        (None, Some(error)) if error["message"].is_string() => {
            let code = error["code"].as_i64().ok_or_else(invalid)?;
            // From -32020 on, the current protocol defines the meaning. A
            // server that answers the probe with any other error is older.
            let legacy = code == -32601
                || (method == "server/discover" && !(-32099..=-32020).contains(&code))
                || (code == -32022
                    && error["data"]["requested"] == MCP_PROTOCOL_LATEST
                    && supports_version(&error["data"]["supported"], MCP_PROTOCOL_LEGACY));
            let error = upstream(format!("MCP JSON-RPC error {code}"));
            Err(if legacy {
                RpcFailure::Unsupported(error)
            } else {
                RpcFailure::Fatal(error)
            })
        }
        _ => Err(invalid().into()),
    }
}

#[derive(Default)]
struct EventStream {
    line: Vec<u8>,
    data: Vec<u8>,
    previous_cr: bool,
}

impl EventStream {
    /// Handle CR, LF and CRLF, including chunk boundaries inside UTF-8 or CRLF.
    fn push(&mut self, bytes: &[u8], id: u64) -> DomainResult<Option<Value>> {
        for &byte in bytes {
            let skip = byte == b'\n' && self.previous_cr;
            self.previous_cr = byte == b'\r';
            if skip {
                continue;
            }
            if byte != b'\n' && byte != b'\r' {
                self.line.push(byte);
                continue;
            }
            if self.line.is_empty() && self.data.iter().all(u8::is_ascii_whitespace) {
                // Servers that can resume a stream open it with an empty event.
                self.data.clear();
            } else if self.line.is_empty() {
                let frame = serde_json::from_slice::<Value>(&self.data)
                    .map_err(|_| upstream("invalid MCP SSE event"))?;
                self.data.clear();
                // The stream may carry notifications or requests in the opposite direction.
                if frame["id"].as_u64() == Some(id) && frame.get("method").is_none() {
                    return Ok(Some(frame));
                }
            } else if let Some(value) = self.line.strip_prefix(b"data:") {
                self.data
                    .extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
                self.data.push(b'\n');
            }
            self.line.clear();
        }
        Ok(None)
    }
}

/// Check decoded JSON so escaping the token cannot cause it to be retained in
/// tool metadata or returned to the caller. Never include a match in errors.
pub(super) fn contains_credential(value: &Value, credential: &str) -> bool {
    match value {
        Value::String(s) => s.contains(credential),
        Value::Array(values) => values.iter().any(|v| contains_credential(v, credential)),
        Value::Object(object) => object
            .iter()
            .any(|(name, v)| name.contains(credential) || contains_credential(v, credential)),
        _ => false,
    }
}
