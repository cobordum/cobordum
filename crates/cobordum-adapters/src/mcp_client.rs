//! Streamable HTTP MCP Client (stateless 2026-07-28 + legacy 2025-11-25) and registry.
mod response;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::mcp::{
    MCP_PROTOCOL_LATEST, MCP_PROTOCOL_LEGACY, McpCallResult, McpClientPort, McpDiscovery,
    McpRegistryEntry, McpRegistryPort, McpServerInfo, RemoteMcpTool,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const MAX_MCP_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
const MAX_MCP_PAGINATION_PAGES: usize = 50;
const MCP_TIMEOUT: Duration = Duration::from_secs(30);

fn upstream(message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

fn private_header(raw: &str) -> DomainResult<reqwest::header::HeaderValue> {
    let mut value = reqwest::header::HeaderValue::from_str(raw)
        .map_err(|_| DomainError::validation("invalid MCP header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn name_header(name: &str) -> String {
    if name.trim() != name
        || !name.bytes().all(|b| (b' '..=b'~').contains(&b))
        || (name.starts_with("=?base64?") && name.ends_with("?="))
    {
        return format!("=?base64?{}?=", B64.encode(name));
    }
    name.to_owned()
}

fn supports_version(versions: &Value, version: &str) -> bool {
    versions.as_array().is_some_and(|items| {
        items.iter().all(Value::is_string) && items.iter().any(|item| item == version)
    })
}

enum RpcFailure {
    // A correlated method or protocol rejection, or an unsupported
    // read-only discovery probe. Never infer this from a tool's HTTP status.
    Unsupported(DomainError),
    Fatal(DomainError),
}

impl From<DomainError> for RpcFailure {
    fn from(error: DomainError) -> Self {
        Self::Fatal(error)
    }
}

impl From<RpcFailure> for DomainError {
    fn from(error: RpcFailure) -> Self {
        match error {
            RpcFailure::Fatal(error) | RpcFailure::Unsupported(error) => error,
        }
    }
}

/// Bounds the versions remembered below. Endpoints come from agent configs.
const MAX_KNOWN_ENDPOINTS: usize = 1024;

#[derive(Debug, Clone)]
pub struct StreamableHttpMcpClient {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
    /// The version each endpoint accepted last. A tool call is sent only
    /// once, so it has to start with the right one.
    versions: Arc<Mutex<HashMap<String, &'static str>>>,
}

/// One operation, including fallback and all pages, shares its client, byte
/// budget and deadline. Legacy request IDs are unique within each session.
struct Operation<'a> {
    client: reqwest::Client,
    endpoint: url::Url,
    auth: Option<&'a str>,
    protocol: &'static str,
    session: Option<Session>,
    next_id: u64,
    remaining_bytes: usize,
}

/// A server can keep a session until its client ends it. This also covers a
/// call that was canceled or timed out.
struct Session {
    id: String,
    end: Option<reqwest::RequestBuilder>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(request) = self.end.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // Servers without this feature answer 405.
            runtime.spawn(request.timeout(Duration::from_secs(5)).send());
        }
    }
}

impl StreamableHttpMcpClient {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            MCP_TIMEOUT,
            "cobordum-mcp-client/1.0",
        )?;
        Ok(Self {
            client,
            ssrf,
            versions: Arc::default(),
        })
    }

    fn known_version(&self, url: &str) -> Option<&'static str> {
        self.versions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url)
            .copied()
    }

    fn remember_version(&self, url: &str, version: Option<&'static str>) {
        let mut versions = self.versions.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(version) = version else {
            versions.remove(url);
            return;
        };
        if versions.len() >= MAX_KNOWN_ENDPOINTS && !versions.contains_key(url) {
            versions.clear();
        }
        versions.insert(url.to_owned(), version);
    }

    fn operation<'a>(&self, url: &str, auth: Option<&'a str>) -> DomainResult<Operation<'a>> {
        let endpoint = self.ssrf.validate_endpoint_url(url, "mcp_server")?;
        let client = if self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                &self.ssrf,
                &endpoint,
                MCP_TIMEOUT,
                "cobordum-mcp-client/1.0",
            )?
        } else {
            self.client.clone()
        };
        Ok(Operation {
            client,
            endpoint,
            auth,
            protocol: MCP_PROTOCOL_LATEST,
            session: None,
            next_id: 1,
            remaining_bytes: MAX_MCP_RESPONSE_BYTES,
        })
    }
}

impl Operation<'_> {
    async fn post(&mut self, method: &str, params: &Value) -> Result<Value, RpcFailure> {
        let mut body = json!({"jsonrpc":"2.0", "method":method, "params":params});
        let id = if method == "notifications/initialized" {
            None
        } else {
            let id = self.next_id;
            self.next_id += 1;
            body["id"] = id.into();
            Some(id)
        };
        let mut request = self
            .client
            .post(self.endpoint.clone())
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Protocol-Version", self.protocol);
        if self.protocol == MCP_PROTOCOL_LATEST {
            body["params"]["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": self.protocol,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {
                    "name":"cobordum-mcp-client", "version":env!("CARGO_PKG_VERSION")
                }
            });
            request = request.header("Mcp-Method", method);
            if let Some(name) = params.get("name").and_then(Value::as_str) {
                request = request.header("Mcp-Name", name_header(name));
            }
        }
        if let Some(auth) = self.auth {
            request = request.header(reqwest::header::AUTHORIZATION, private_header(auth)?);
        }
        if let Some(session) = &self.session {
            request = request.header("Mcp-Session-Id", private_header(&session.id)?);
        }
        let response = request
            .json(&body)
            .send()
            .await
            .map_err(|e| upstream(e.without_url().to_string()))?;
        if method == "initialize"
            && response.status().is_success()
            && let Some(sid) = response.headers().get("Mcp-Session-Id")
        {
            let id = sid
                .to_str()
                .ok()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or_else(|| upstream("invalid MCP session id"))?
                .to_owned();
            let mut end = self
                .client
                .delete(self.endpoint.clone())
                .header("Mcp-Protocol-Version", self.protocol)
                .header("Mcp-Session-Id", private_header(&id)?);
            if let Some(auth) = self.auth {
                end = end.header(reqwest::header::AUTHORIZATION, private_header(auth)?);
            }
            self.session = Some(Session { id, end: Some(end) });
        }
        let result = response::read_reply(response, id, &mut self.remaining_bytes, method).await?;
        if let Some(auth) = self.auth {
            let credential = auth.split_once(' ').map_or(auth, |(_, token)| token).trim();
            if !credential.is_empty() && response::contains_credential(&result, credential) {
                return Err(upstream("MCP reply included an authentication credential").into());
            }
        }
        Ok(result)
    }

    async fn initialize_legacy(&mut self) -> DomainResult<Value> {
        self.protocol = MCP_PROTOCOL_LEGACY;
        self.next_id = 1;
        let result = self.post("initialize", &json!({
            "protocolVersion": MCP_PROTOCOL_LEGACY,
            "capabilities": {},
            "clientInfo": {"name": "cobordum-mcp-client", "version": env!("CARGO_PKG_VERSION")}
        })).await?;
        if result["protocolVersion"] != MCP_PROTOCOL_LEGACY {
            return Err(upstream("unsupported legacy MCP protocol version"));
        }
        self.post("notifications/initialized", &json!({})).await?;
        Ok(result)
    }

    /// Settle the version with a read-only probe. A legacy session is ready
    /// for requests afterwards.
    async fn negotiate(&mut self) -> DomainResult<Value> {
        let metadata = match self.post("server/discover", &json!({})).await {
            Ok(value) => value,
            Err(RpcFailure::Unsupported(_)) => self.initialize_legacy().await?,
            Err(RpcFailure::Fatal(error)) => return Err(error),
        };
        if metadata
            .get("protocolVersion")
            .is_some_and(|v| v != self.protocol)
            || metadata
                .get("supportedVersions")
                .is_some_and(|v| !supports_version(v, self.protocol))
        {
            return Err(upstream("unexpected MCP protocol version"));
        }
        Ok(metadata)
    }

    async fn discover(&mut self) -> DomainResult<McpDiscovery> {
        let metadata = self.negotiate().await?;
        let server_info = metadata["_meta"]
            .get("io.modelcontextprotocol/serverInfo")
            .or_else(|| metadata.get("serverInfo"))
            .map(McpServerInfo::deserialize)
            .transpose()
            .map_err(|_| upstream("invalid MCP server information"))?;
        let mut page = if self.protocol == MCP_PROTOCOL_LATEST && metadata.get("tools").is_some() {
            metadata
        } else if self.protocol == MCP_PROTOCOL_LEGACY || metadata.get("capabilities").is_some() {
            self.post("tools/list", &json!({})).await?
        } else {
            return Err(upstream("missing MCP tool inventory"));
        };
        let mut tools = Vec::new();
        let mut names = BTreeSet::new();
        let mut cursors = BTreeSet::new();
        for index in 1..=MAX_MCP_PAGINATION_PAGES {
            let list: ToolPage =
                serde_json::from_value(page).map_err(|_| upstream("invalid MCP tool inventory"))?;
            for tool in list.tools {
                if tool.name.trim().is_empty()
                    || tool.name.contains('*')
                    || tool
                        .name
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                    || !tool.input_schema.is_object()
                    || !names.insert(tool.name.clone())
                {
                    return Err(upstream("invalid or duplicate MCP tool definition"));
                }
                tools.push(RemoteMcpTool {
                    name: tool.name,
                    description: tool.description,
                    input_schema: tool.input_schema,
                });
            }
            let Some(cursor) = list.next_cursor.filter(|s| !s.is_empty()) else {
                return Ok(McpDiscovery {
                    protocol_version: Some(self.protocol.to_owned()),
                    server_info,
                    tools,
                });
            };
            if index == MAX_MCP_PAGINATION_PAGES || !cursors.insert(cursor.clone()) {
                return Err(upstream("MCP pagination limit exceeded or repeated cursor"));
            }
            page = self.post("tools/list", &json!({"cursor":cursor})).await?;
        }
        Err(upstream("MCP pagination limit exceeded"))
    }

    async fn call(
        &mut self,
        known: Option<&'static str>,
        params: Value,
    ) -> DomainResult<McpCallResult> {
        match known {
            Some(MCP_PROTOCOL_LEGACY) => {
                self.initialize_legacy().await?;
            }
            Some(_) => {}
            None => {
                self.negotiate().await?;
            }
        }
        let value = match self.post("tools/call", &params).await {
            Ok(value) => value,
            Err(RpcFailure::Fatal(error)) => return Err(error),
            Err(RpcFailure::Unsupported(_)) if self.protocol == MCP_PROTOCOL_LATEST => {
                self.initialize_legacy().await?;
                self.post("tools/call", &params).await?
            }
            Err(RpcFailure::Unsupported(error)) => return Err(error),
        };
        let result: ToolResult =
            serde_json::from_value(value).map_err(|_| upstream("invalid MCP tool result"))?;
        Ok(McpCallResult {
            is_error: result.is_error,
            content: result.content,
        })
    }
}

#[derive(Deserialize)]
struct ToolPage {
    tools: Vec<ToolDefinition>,
    #[serde(rename = "nextCursor")]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct ToolDefinition {
    name: String,
    description: Option<String>,
    #[serde(rename = "inputSchema", default = "empty_object_schema")]
    input_schema: Value,
}

fn empty_object_schema() -> Value {
    json!({"type":"object"})
}

#[derive(Deserialize)]
struct ToolResult {
    #[serde(default, rename = "isError")]
    is_error: bool,
    content: Vec<Value>,
}

#[async_trait]
impl McpClientPort for StreamableHttpMcpClient {
    async fn exchange_authorization_code(
        &self,
        token_endpoint: &str,
        form: &[(&str, &str)],
    ) -> DomainResult<Value> {
        let op = self.operation(token_endpoint, None)?;
        let response = op
            .client
            .post(op.endpoint)
            .timeout(Duration::from_secs(15))
            .form(form)
            .send()
            .await
            .map_err(|error| {
                upstream(format!(
                    "MCP OAuth exchange failed: {}",
                    error.without_url()
                ))
            })?;
        if !response.status().is_success() {
            return Err(upstream(format!(
                "MCP OAuth token endpoint returned HTTP {}",
                response.status()
            )));
        }
        let bytes = crate::ssrf_http::read_bounded_response(response, 256 * 1024)
            .await
            .map_err(|_| upstream("MCP OAuth token response unreadable or larger than 256 KiB"))?;
        serde_json::from_slice(&bytes).map_err(|_| upstream("invalid MCP OAuth token response"))
    }

    async fn discover_tools(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<Vec<RemoteMcpTool>> {
        Ok(self.discover_server(endpoint_url, auth_header).await?.tools)
    }

    async fn discover_server(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<McpDiscovery> {
        let mut op = self.operation(endpoint_url, auth_header)?;
        let discovery = tokio::time::timeout(MCP_TIMEOUT, op.discover())
            .await
            .map_err(|_| upstream("MCP discovery timed out"))??;
        self.remember_version(endpoint_url, Some(op.protocol));
        Ok(discovery)
    }

    async fn call_tool(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        tool_name: &str,
        arguments: Value,
    ) -> DomainResult<McpCallResult> {
        if tool_name.trim().is_empty() || !arguments.is_object() {
            return Err(DomainError::validation(
                "MCP tool requires a name and object arguments",
            ));
        }
        let mut op = self.operation(endpoint_url, auth_header)?;
        let params = json!({"name":tool_name, "arguments":arguments});
        let known = self.known_version(endpoint_url);
        let result = tokio::time::timeout(MCP_TIMEOUT, op.call(known, params))
            .await
            .map_err(|_| upstream("MCP tool call timed out"))
            .flatten();
        // The server may have been upgraded. Ask again before the next call.
        self.remember_version(endpoint_url, result.is_ok().then_some(op.protocol));
        result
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
        let query = query.unwrap_or_default().to_lowercase();
        let terms: Vec<_> = query.split_whitespace().collect();
        let mut scored: Vec<_> = self
            .entries
            .iter()
            .filter_map(|entry| {
                let fields = [
                    (entry.title.to_lowercase(), 5),
                    (entry.description.to_lowercase(), 2),
                    (entry.name.to_lowercase(), 1),
                    (entry.remote_url.to_lowercase(), 11),
                ];
                let mut score = 0;
                for term in &terms {
                    let weight: usize = fields
                        .iter()
                        .filter(|(field, _)| {
                            field.starts_with(term)
                                || field.match_indices(term).any(|(index, _)| {
                                    field[..index]
                                        .chars()
                                        .next_back()
                                        .is_some_and(|c| !c.is_alphanumeric())
                                })
                        })
                        .map(|(_, weight)| *weight)
                        .sum();
                    if weight == 0 {
                        return None;
                    }
                    score += weight;
                }
                Some((score, entry))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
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
                "id": 3,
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
                "id": 2,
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

#[cfg(test)]
mod regression;
