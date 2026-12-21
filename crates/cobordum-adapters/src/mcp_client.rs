//! Streamable HTTP MCP Client (Stateless 2026-07-28 + Legacy 2025-11-25 fallback) + Registry.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::mcp::{McpCallResult, McpClientPort, McpRegistryEntry, McpRegistryPort, RemoteMcpTool};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct StreamableHttpMcpClient {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl StreamableHttpMcpClient {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent("cobordum-mcp-client/1.0")
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        Ok(Self { client, ssrf })
    }

    async fn rpc_post(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        protocol_version: &str,
        method: &str,
        params: serde_json::Value,
    ) -> DomainResult<serde_json::Value> {
        self.ssrf.validate_endpoint_url(endpoint_url, "mcp_server")?;
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut req = self
            .client
            .post(endpoint_url)
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Protocol-Version", protocol_version)
            .json(&body);
        if let Some(auth) = auth_header {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        if !status.is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("MCP server HTTP {status}: {val}"),
            ));
        }
        if let Some(err) = val.get("error") {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("MCP JSON-RPC error: {err}"),
            ));
        }
        Ok(val.get("result").cloned().unwrap_or(serde_json::Value::Null))
    }
}

#[async_trait]
impl McpClientPort for StreamableHttpMcpClient {
    async fn discover_tools(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<Vec<RemoteMcpTool>> {
        // Try stateless MCP 2026-07-28 `server/discover`, fallback to 2025-11-25 `tools/list`
        let res = match self
            .rpc_post(
                endpoint_url,
                auth_header,
                "2026-07-28",
                "server/discover",
                serde_json::json!({}),
            )
            .await
        {
            Ok(v) => v,
            Err(_) => {
                self.rpc_post(
                    endpoint_url,
                    auth_header,
                    "2025-11-25",
                    "tools/list",
                    serde_json::json!({}),
                )
                .await?
            }
        };

        let mut tools = Vec::new();
        if let Some(arr) = res.get("tools").and_then(serde_json::Value::as_array) {
            for t in arr {
                if let Some(name) = t.get("name").and_then(serde_json::Value::as_str) {
                    tools.push(RemoteMcpTool {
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
        Ok(tools)
    }

    async fn call_tool(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> DomainResult<McpCallResult> {
        let res = self
            .rpc_post(
                endpoint_url,
                auth_header,
                "2026-07-28",
                "tools/call",
                serde_json::json!({
                    "name": tool_name,
                    "arguments": arguments,
                }),
            )
            .await?;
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
                    name: "com.omnara/omnara".to_owned(),
                    title: "Omnara / Cobordum".to_owned(),
                    description: "Launch and manage AI agents across models and machines.".to_owned(),
                    remote_url: "https://app.omnara.com/mcp".to_owned(),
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
        scored.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.name.cmp(&b.1.name))
        });
        scored
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect()
    }
}
