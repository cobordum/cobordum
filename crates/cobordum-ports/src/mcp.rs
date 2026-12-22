use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use serde::{Deserialize, Serialize};

pub const MCP_PROTOCOL_LATEST: &str = "2026-07-28";
pub const MCP_PROTOCOL_LEGACY: &str = "2025-11-25";
pub const MCP_VERSIONS: [&str; 2] = [MCP_PROTOCOL_LATEST, MCP_PROTOCOL_LEGACY];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteMcpTool {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(alias = "websiteUrl", skip_serializing_if = "Option::is_none")]
    pub website_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpDiscovery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_info: Option<McpServerInfo>,
    pub tools: Vec<RemoteMcpTool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCallResult {
    pub is_error: bool,
    pub content: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRegistryEntry {
    pub name: String,
    pub title: String,
    pub description: String,
    pub remote_url: String,
}

/// Outbound MCP Client port (stateless 2026-07-28 + legacy 2025-11-25 fallback).
#[async_trait]
pub trait McpClientPort: Send + Sync {
    /// Exchange an authorization code through the same guarded transport as
    /// tool calls. No default network access for disabled or test clients.
    async fn exchange_authorization_code(
        &self,
        _token_endpoint: &str,
        _form: &[(&str, &str)],
    ) -> DomainResult<serde_json::Value> {
        Err(DomainError::new(
            ErrorCode::ServiceUnavailable,
            "MCP OAuth exchange unavailable",
        ))
    }

    async fn discover_tools(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<Vec<RemoteMcpTool>>;

    /// Include negotiated metadata where the transport supplies it.
    async fn discover_server(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<McpDiscovery> {
        Ok(McpDiscovery {
            protocol_version: None,
            server_info: None,
            tools: self.discover_tools(endpoint_url, auth_header).await?,
        })
    }

    /// A tool may have side effects. An ambiguous transport failure must
    /// never be treated as evidence that the remote method did not run.
    async fn call_tool(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> DomainResult<McpCallResult>;
}

pub trait McpRegistryPort: Send + Sync {
    fn search(&self, query: Option<&str>, limit: usize, offset: usize) -> Vec<McpRegistryEntry>;
}
