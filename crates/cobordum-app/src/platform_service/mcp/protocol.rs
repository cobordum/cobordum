//! Validate the envelope before dispatch, including for direct in-process calls.
use super::{AuthContext, COBORDUM_MCP_SERVER_TOOLS, PlatformService, mcp_tool_input_schema};
use cobordum_ports::mcp::{MCP_PROTOCOL_LEGACY, MCP_VERSIONS};
use serde_json::{Value, json};

/// Only the initialized notification may omit an ID. A malformed tools/call
/// cannot be mistaken for an unacknowledged write.
pub struct McpRequest<'a> {
    id: Option<&'a Value>,
    method: &'a str,
    params: &'a Value,
}

// Parameters can contain secret material or a complete configuration.
impl std::fmt::Debug for McpRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl<'a> McpRequest<'a> {
    pub fn parse(body: &'a Value) -> Result<Self, Value> {
        let id = body
            .get("id")
            .filter(|v| v.is_string() || v.is_i64() || v.is_u64());
        let method = body["method"].as_str().unwrap_or_default();
        let request = Self {
            id,
            method,
            params: &body["params"],
        };
        let notification = method == "notifications/initialized";
        if body["jsonrpc"] != "2.0"
            || method.is_empty()
            || body.get("error").is_some()
            || body.get("result").is_some()
            || (notification && body.get("id").is_some())
            || (!notification && id.is_none())
        {
            return Err(request.error(-32600, "invalid MCP request"));
        }
        if body.get("params").is_some_and(|p| !p.is_object())
            || request.params.get("_meta").is_some_and(|m| !m.is_object())
        {
            return Err(request.error(-32602, "invalid MCP parameters"));
        }
        let meta = &request.params["_meta"];
        let info = meta.get("io.modelcontextprotocol/clientInfo");
        let capabilities = meta.get("io.modelcontextprotocol/clientCapabilities");
        let version = meta.get("io.modelcontextprotocol/protocolVersion");
        if (version.is_some() || capabilities.is_some() || info.is_some())
            && (request
                .version()
                .is_none_or(|v| v.is_empty() || v == MCP_PROTOCOL_LEGACY)
                || !capabilities.is_some_and(Value::is_object)
                || info.is_some_and(|value| {
                    !value["name"].is_string() || !value["version"].is_string()
                }))
        {
            return Err(request.error(-32602, "invalid MCP request metadata"));
        }
        Ok(request)
    }

    pub fn method(&self) -> &str {
        self.method
    }

    pub fn params(&self) -> &Value {
        self.params
    }

    pub fn version(&self) -> Option<&str> {
        self.params["_meta"]["io.modelcontextprotocol/protocolVersion"].as_str()
    }

    pub fn error(&self, code: i64, message: &str) -> Value {
        let mut reply = json!({"jsonrpc":"2.0","error":{"code":code,"message":message}});
        if let Some(id) = self.id {
            reply["id"] = id.clone();
        }
        reply
    }

    pub fn unsupported(&self, version: &str) -> Value {
        let mut reply = self.error(-32022, "unsupported MCP protocol version");
        reply["error"]["data"] = json!({"supported":MCP_VERSIONS, "requested":version});
        reply
    }
}

impl PlatformService {
    pub async fn handle_mcp_jsonrpc(&self, ctx: &AuthContext, body: &Value) -> Value {
        match McpRequest::parse(body) {
            Ok(request) => self.handle_mcp_request(ctx, request).await,
            Err(error) => error,
        }
    }

    pub async fn handle_mcp_request(&self, ctx: &AuthContext, request: McpRequest<'_>) -> Value {
        let params = request.params;
        let modern = request.version().is_some();
        if let Some(version) = request.version()
            && !MCP_VERSIONS.contains(&version)
        {
            return request.unsupported(version);
        }

        let info = || json!({"name":"cobordum","version":env!("CARGO_PKG_VERSION")});
        let capabilities = || json!({"tools":{"listChanged":false}});
        let mut result = match request.method {
            "initialize" if !modern => json!({
                "protocolVersion": MCP_PROTOCOL_LEGACY,
                "serverInfo": info(),
                "capabilities": capabilities(),
            }),
            "notifications/initialized" if !modern => return Value::Null,
            "server/discover" => json!({
                "supportedVersions": MCP_VERSIONS,
                "capabilities":capabilities(),
                "_meta":{"io.modelcontextprotocol/serverInfo":info()},
            }),
            "ping" => json!({}),
            "tools/list" => {
                let tools: Vec<Value> = COBORDUM_MCP_SERVER_TOOLS.iter().map(|(name, desc)| {
                    json!({"name":name, "description":desc, "inputSchema":mcp_tool_input_schema(name)})
                }).collect();
                json!({"tools":tools})
            }
            "tools/call" => {
                let Some(name) = params["name"].as_str() else {
                    return request.error(-32602, "missing MCP tool name");
                };
                if !COBORDUM_MCP_SERVER_TOOLS.iter().any(|(n, _)| *n == name) {
                    return request.error(-32602, "unknown MCP tool");
                }
                let empty = json!({});
                let args = params.get("arguments").unwrap_or(&empty);
                if !args.is_object() {
                    return request.error(-32602, "MCP tool arguments must be an object");
                }
                let (content, is_err) = match self.dispatch_mcp_tool(ctx, name, args).await {
                    Ok(value) => (value, false),
                    Err(error) => (
                        json!({"error":error.message,"code":format!("{:?}", error.code)}),
                        true,
                    ),
                };
                json!({
                    "content":[{"type":"text","text":content.to_string()}],
                    "structuredContent":content,
                    "isError":is_err,
                })
            }
            _ => return request.error(-32601, "MCP method not found"),
        };
        if modern || request.method == "server/discover" {
            result["resultType"] = json!("complete");
        }
        json!({"jsonrpc":"2.0","id":request.id,"result":result})
    }
}
