//! Streamable HTTP MCP Client (Stateless 2026-07-28 + Legacy 2025-11-25 fallback) + Registry.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::mcp::{
    McpCallResult, McpClientPort, McpRegistryEntry, McpRegistryPort, RemoteMcpTool,
};
use std::time::Duration;

const MCP_PROTOCOL_LATEST: &str = "2026-07-28";
const MCP_PROTOCOL_LEGACY: &str = "2025-11-25";
const MAX_MCP_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
const MAX_MCP_PAGINATION_PAGES: usize = 50;

#[derive(Debug)]
enum RpcOutcome {
    Result {
        value: serde_json::Value,
        session_id: Option<String>,
    },
    /// Errors eligible for protocol fallback (HTTP 400/404/405 or JSON-RPC `-32601` Method not found).
    FallbackEligible(DomainError),
    /// Fatal errors (SSRF, 401/403 auth, 5xx, transport) that MUST NEVER trigger fallback.
    Fatal(DomainError),
}

#[derive(Debug, Clone)]
pub struct StreamableHttpMcpClient {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl StreamableHttpMcpClient {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(30),
            "cobordum-mcp-client/1.0",
        )?;
        Ok(Self { client, ssrf })
    }

    fn client_for_url(&self, url: &url::Url) -> DomainResult<reqwest::Client> {
        if self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                &self.ssrf,
                url,
                Duration::from_secs(30),
                "cobordum-mcp-client/1.0",
            )
        } else {
            Ok(self.client.clone())
        }
    }

    async fn rpc_post_raw(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        protocol_version: &str,
        session_id: Option<&str>,
        body: &serde_json::Value,
        expect_id: Option<u64>,
    ) -> RpcOutcome {
        let parsed = match self.ssrf.validate_endpoint_url(endpoint_url, "mcp_server") {
            Ok(u) => u,
            Err(e) => return RpcOutcome::Fatal(e),
        };
        let client = match self.client_for_url(&parsed) {
            Ok(c) => c,
            Err(e) => return RpcOutcome::Fatal(e),
        };
        let mut req = client
            .post(parsed.as_str())
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Protocol-Version", protocol_version)
            .json(body);
        if let Some(auth) = auth_header {
            req = req.header("Authorization", auth);
        }
        if let Some(sid) = session_id {
            req = req.header("Mcp-Session-Id", sid);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return RpcOutcome::Fatal(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    e.to_string(),
                ));
            }
        };
        let status = resp.status();
        let resp_session_id = resp
            .headers()
            .get("Mcp-Session-Id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_ascii_lowercase();

        let bytes =
            match crate::ssrf_http::read_bounded_response(resp, MAX_MCP_RESPONSE_BYTES).await {
                Ok(b) => b,
                Err(e) => return RpcOutcome::Fatal(e),
            };

        if !status.is_success() {
            let redacted =
                crate::observability::redact_secrets_for_log(&String::from_utf8_lossy(&bytes));
            let snippet: String = redacted.chars().take(2048).collect();
            let err = DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("MCP server HTTP {status}: {snippet}"),
            );
            // ONLY HTTP 400/404/405 are eligible for 2025-11-25 fallback; never 401/403/5xx!
            if matches!(status.as_u16(), 400 | 404 | 405) {
                return RpcOutcome::FallbackEligible(err);
            }
            return RpcOutcome::Fatal(err);
        }

        // Notifications (no id expected) accept empty 200/202/204 responses cleanly.
        let Some(target_id) = expect_id else {
            return RpcOutcome::Result {
                value: serde_json::Value::Null,
                session_id: resp_session_id,
            };
        };

        let val = if content_type.contains("text/event-stream") {
            match extract_sse_jsonrpc_frame(&bytes, target_id) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::Fatal(e),
            }
        } else {
            match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(v) => v,
                Err(e) => {
                    return RpcOutcome::Fatal(DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        format!("MCP JSON parse error: {e}"),
                    ));
                }
            }
        };

        if let Some(err_obj) = val.get("error") {
            let code = err_obj.get("code").and_then(serde_json::Value::as_i64);
            let err = DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("MCP JSON-RPC error: {err_obj}"),
            );
            if code == Some(-32601) {
                return RpcOutcome::FallbackEligible(err);
            }
            return RpcOutcome::Fatal(err);
        }

        RpcOutcome::Result {
            value: val
                .get("result")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            session_id: resp_session_id,
        }
    }

    async fn rpc_post(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        protocol_version: &str,
        session_id: Option<&str>,
        method: &str,
        params: serde_json::Value,
    ) -> RpcOutcome {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        self.rpc_post_raw(
            endpoint_url,
            auth_header,
            protocol_version,
            session_id,
            &body,
            Some(1),
        )
        .await
    }

    /// Performs a full legacy MCP 2025-11-25 handshake (`initialize` -> `Mcp-Session-Id` -> `notifications/initialized`).
    async fn initialize_legacy_session(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<Option<String>> {
        let init_params = serde_json::json!({
            "protocolVersion": MCP_PROTOCOL_LEGACY,
            "capabilities": {},
            "clientInfo": {
                "name": "cobordum-mcp-client",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });
        let session_id = match self
            .rpc_post(
                endpoint_url,
                auth_header,
                MCP_PROTOCOL_LEGACY,
                None,
                "initialize",
                init_params,
            )
            .await
        {
            RpcOutcome::Result { session_id, .. } => session_id,
            RpcOutcome::FallbackEligible(e) | RpcOutcome::Fatal(e) => return Err(e),
        };

        let notif_body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {},
        });
        match self
            .rpc_post_raw(
                endpoint_url,
                auth_header,
                MCP_PROTOCOL_LEGACY,
                session_id.as_deref(),
                &notif_body,
                None,
            )
            .await
        {
            RpcOutcome::Result { .. } => Ok(session_id),
            RpcOutcome::FallbackEligible(e) | RpcOutcome::Fatal(e) => Err(e),
        }
    }
}

/// Extracts the JSON-RPC frame matching `"id": target_id` from a `text/event-stream` response body.
fn extract_sse_jsonrpc_frame(bytes: &[u8], target_id: u64) -> DomainResult<serde_json::Value> {
    let text = String::from_utf8_lossy(bytes);
    let mut data_lines: Vec<&str> = Vec::new();
    let mut first_json_fallback: Option<serde_json::Value> = None;

    let mut process_event = |lines: &mut Vec<&str>| -> Option<serde_json::Value> {
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join("\n");
        lines.clear();
        let trimmed = joined.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return None;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let id_matches = val.get("id").and_then(serde_json::Value::as_u64) == Some(target_id)
                || val.get("id").and_then(serde_json::Value::as_str)
                    == Some(target_id.to_string().as_str());
            if id_matches {
                return Some(val);
            }
            if first_json_fallback.is_none()
                && (val.get("result").is_some() || val.get("error").is_some())
            {
                first_json_fallback = Some(val);
            }
        }
        None
    };

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(found) = process_event(&mut data_lines) {
                return Ok(found);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }
    if let Some(found) = process_event(&mut data_lines) {
        return Ok(found);
    }
    if let Some(fallback) = first_json_fallback {
        return Ok(fallback);
    }
    Err(DomainError::new(
        ErrorCode::UpstreamUnavailable,
        format!("MCP SSE stream contained no JSON-RPC response frame matching id={target_id}"),
    ))
}

fn append_tools_from_value(res: &serde_json::Value, out: &mut Vec<RemoteMcpTool>) {
    if let Some(arr) = res.get("tools").and_then(serde_json::Value::as_array) {
        for t in arr {
            if let Some(name) = t.get("name").and_then(serde_json::Value::as_str) {
                out.push(RemoteMcpTool {
                    name: name.to_owned(),
                    description: t
                        .get("description")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    input_schema: t
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({"type": "object"})),
                });
            }
        }
    }
}

#[async_trait]
impl McpClientPort for StreamableHttpMcpClient {
    async fn discover_tools(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<Vec<RemoteMcpTool>> {
        // 1. Try stateless MCP 2026-07-28 `server/discover` first.
        match self
            .rpc_post(
                endpoint_url,
                auth_header,
                MCP_PROTOCOL_LATEST,
                None,
                "server/discover",
                serde_json::json!({}),
            )
            .await
        {
            RpcOutcome::Result { value, .. } => {
                let mut tools = Vec::new();
                append_tools_from_value(&value, &mut tools);
                return Ok(tools);
            }
            RpcOutcome::Fatal(e) => return Err(e),
            RpcOutcome::FallbackEligible(_) => {}
        }

        // 2. Legacy 2025-11-25 fallback: initialize -> Mcp-Session-Id -> notifications/initialized -> paginated tools/list
        let session_id = self
            .initialize_legacy_session(endpoint_url, auth_header)
            .await?;

        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_MCP_PAGINATION_PAGES {
            let params = match &cursor {
                Some(c) => serde_json::json!({"cursor": c}),
                None => serde_json::json!({}),
            };
            let res = match self
                .rpc_post(
                    endpoint_url,
                    auth_header,
                    MCP_PROTOCOL_LEGACY,
                    session_id.as_deref(),
                    "tools/list",
                    params,
                )
                .await
            {
                RpcOutcome::Result { value, .. } => value,
                RpcOutcome::FallbackEligible(e) | RpcOutcome::Fatal(e) => return Err(e),
            };
            append_tools_from_value(&res, &mut tools);
            match res
                .get("nextCursor")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(next) => cursor = Some(next.to_owned()),
                None => break,
            }
        }
        Ok(tools)
    }

    async fn call_tool(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> DomainResult<McpCallResult> {
        let params = serde_json::json!({
            "name": tool_name,
            "arguments": arguments,
        });
        let res = match self
            .rpc_post(
                endpoint_url,
                auth_header,
                MCP_PROTOCOL_LATEST,
                None,
                "tools/call",
                params.clone(),
            )
            .await
        {
            RpcOutcome::Result { value, .. } => value,
            RpcOutcome::Fatal(e) => return Err(e),
            RpcOutcome::FallbackEligible(_) => {
                // Full 2025-11-25 session handshake + Mcp-Session-Id fallback for tools/call
                let session_id = self
                    .initialize_legacy_session(endpoint_url, auth_header)
                    .await?;
                match self
                    .rpc_post(
                        endpoint_url,
                        auth_header,
                        MCP_PROTOCOL_LEGACY,
                        session_id.as_deref(),
                        "tools/call",
                        params,
                    )
                    .await
                {
                    RpcOutcome::Result { value, .. } => value,
                    RpcOutcome::FallbackEligible(e) | RpcOutcome::Fatal(e) => return Err(e),
                }
            }
        };

        let is_error = res
            .get("isError")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let content = res
            .get("content")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(McpCallResult { is_error, content })
    }
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryMcpRegistry {
    entries: Vec<McpRegistryEntry>,
}

impl InMemoryMcpRegistry {
    pub fn with_defaults() -> Self {
        Self {
            entries: vec![
                McpRegistryEntry {
                    name: "dev.cobordum/cobordum".to_owned(),
                    title: "Cobordum".to_owned(),
                    description: "Launch and manage AI agents across models and machines."
                        .to_owned(),
                    remote_url: "https://app.cobordum.dev/mcp".to_owned(),
                },
                McpRegistryEntry {
                    name: "ai.exa/search".to_owned(),
                    title: "Exa Web Search".to_owned(),
                    description: "Real-time web search and content retrieval.".to_owned(),
                    remote_url: "https://mcp.exa.ai/mcp".to_owned(),
                },
            ],
        }
    }
}

impl McpRegistryPort for InMemoryMcpRegistry {
    fn search(&self, query: Option<&str>, limit: usize, offset: usize) -> Vec<McpRegistryEntry> {
        let mut scored: Vec<(f64, &McpRegistryEntry)> = self
            .entries
            .iter()
            .filter_map(|e| {
                let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) else {
                    return Some((1.0, e));
                };
                let ql = q.to_lowercase();
                let mut score = 0.0;
                if e.title.to_lowercase().contains(&ql) {
                    score += 5.0;
                }
                if e.description.to_lowercase().contains(&ql) {
                    score += 2.0;
                }
                if e.name.to_lowercase().contains(&ql) {
                    score += 1.0;
                }
                if e.remote_url.to_lowercase().contains(&ql) {
                    score += 11.0;
                }
                (score > 0.0).then_some((score, e))
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        scored
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn loopback_client() -> StreamableHttpMcpClient {
        StreamableHttpMcpClient::new(SsrfPolicy {
            allowlist: vec![],
            allow_loopback: true,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn parses_sse_event_stream_and_paginates_legacy_fallback_with_session_id() {
        let server = MockServer::start().await;

        // 1. 2026-07-28 server/discover returns -32601 Method not found
        Mock::given(method("POST"))
            .and(header("Mcp-Protocol-Version", "2026-07-28"))
            .and(body_partial_json(
                serde_json::json!({"method": "server/discover"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": { "code": -32601, "message": "Method not found" }
            })))
            .mount(&server)
            .await;

        // 2. 2025-11-25 initialize responds with text/event-stream + Mcp-Session-Id
        let init_sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25\"}}\n\n";
        Mock::given(method("POST"))
            .and(header("Mcp-Protocol-Version", "2025-11-25"))
            .and(body_partial_json(
                serde_json::json!({"method": "initialize"}),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Mcp-Session-Id", "sess-abc")
                    .set_body_raw(init_sse, "text/event-stream"),
            )
            .mount(&server)
            .await;

        // 3. notifications/initialized carries Mcp-Session-Id
        Mock::given(method("POST"))
            .and(header("Mcp-Session-Id", "sess-abc"))
            .and(body_partial_json(
                serde_json::json!({"method": "notifications/initialized"}),
            ))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;

        // 4. tools/list page 2 (mount more specific cursor matcher BEFORE page 1!)
        Mock::given(method("POST"))
            .and(header("Mcp-Session-Id", "sess-abc"))
            .and(body_partial_json(
                serde_json::json!({"method": "tools/list", "params": {"cursor": "page2"}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [{ "name": "tool_b", "description": "B" }]
                }
            })))
            .mount(&server)
            .await;

        // 5. tools/list page 1 returns nextCursor
        Mock::given(method("POST"))
            .and(header("Mcp-Session-Id", "sess-abc"))
            .and(body_partial_json(
                serde_json::json!({"method": "tools/list", "params": {}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [{ "name": "tool_a", "description": "A" }],
                    "nextCursor": "page2"
                }
            })))
            .mount(&server)
            .await;

        let client = loopback_client();
        let tools = client.discover_tools(&server.uri(), None).await.unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["tool_a", "tool_b"]);
    }

    #[tokio::test]
    async fn does_not_swallow_401_auth_error_into_fallback() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
            .mount(&server)
            .await;

        let client = loopback_client();
        let err = client
            .discover_tools(&server.uri(), None)
            .await
            .unwrap_err();
        assert!(err.message.contains("401"));
        // Verify only 1 request was made (no fallback attempt after 401!)
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
    }
}
