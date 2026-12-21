use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteMcpTool {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: serde_json::Value,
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
    async fn discover_tools(
        &self,
        endpoint_url: &str,
        auth_header: Option<&str>,
    ) -> DomainResult<Vec<RemoteMcpTool>>;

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
