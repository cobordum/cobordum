//! Streamable HTTP management endpoint. Bind modern routing metadata to the
//! JSON-RPC envelope before any management service can modify stored state.
use super::*;
use axum::extract::rejection::JsonRejection;
use cobordum_app::platform_service::{COBORDUM_MCP_SERVER_TOOLS, McpRequest};
use cobordum_ports::mcp::{MCP_PROTOCOL_LATEST, MCP_PROTOCOL_LEGACY};
use serde_json::{Value, json};

pub(super) async fn mcp_endpoint(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    headers: HeaderMap,
    body: Result<Json<Value>, JsonRejection>,
) -> Response {
    if !origin_matches(&headers, &app.deps.config.public_url) {
        return rpc_error(StatusCode::FORBIDDEN, -32600, "invalid MCP origin");
    }
    let body = match body {
        Ok(Json(value)) => value,
        Err(error) => {
            return rpc_error(error.status(), -32700, "invalid MCP JSON body");
        }
    };
    let request = match McpRequest::parse(&body) {
        Ok(request) => request,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(error)).into_response(),
    };
    if let Err(error) = check_headers(&headers, &request) {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    let reply = app.platform.handle_mcp_request(&ctx, request).await;
    if reply.is_null() {
        return StatusCode::ACCEPTED.into_response();
    }
    let status = match reply["error"]["code"].as_i64() {
        Some(-32601) => StatusCode::NOT_FOUND,
        Some(_) => StatusCode::BAD_REQUEST,
        None => StatusCode::OK,
    };
    (status, Json(reply)).into_response()
}

fn rpc_error(status: StatusCode, code: i64, message: &str) -> Response {
    (
        status,
        Json(json!({"jsonrpc":"2.0","error":{"code":code,"message":message}})),
    )
        .into_response()
}

fn origin_matches(headers: &HeaderMap, public_url: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    origins.next().is_none()
        && url::Url::parse(public_url).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && origin.as_bytes() == url.origin().ascii_serialization().as_bytes()
        })
}

fn check_headers(headers: &HeaderMap, request: &McpRequest<'_>) -> Result<(), Value> {
    let mismatch = || request.error(-32020, "MCP headers do not match request");
    let single = |key| {
        let mut values = headers.get_all(key).iter();
        let value = values
            .next()
            .map(HeaderValue::to_str)
            .transpose()
            .map_err(|_| mismatch())?;
        if values.next().is_some() {
            return Err(mismatch());
        }
        Ok(value)
    };
    let version = single("mcp-protocol-version")?;
    let method = single("mcp-method")?;
    let name = single("mcp-name")?;
    let declared = request.version();
    // Existing headerless callers and legacy clients send no modern routing
    // metadata. A partial set of modern headers cannot enter that path.
    if declared.is_none() && method.is_none() && name.is_none() {
        match version {
            None | Some(MCP_PROTOCOL_LEGACY) => return Ok(()),
            Some(MCP_PROTOCOL_LATEST) => return Err(request.error(-32602, "missing MCP metadata")),
            Some(other) => return Err(request.unsupported(other)),
        }
    }
    let version = version.ok_or_else(mismatch)?;
    let declared = declared.ok_or_else(|| request.error(-32602, "missing MCP metadata"))?;
    if version != declared || method != Some(request.method()) {
        return Err(mismatch());
    }
    if version != MCP_PROTOCOL_LATEST {
        return Err(request.unsupported(version));
    }
    if request.method() == "tools/call" {
        let expected = request.params()["name"]
            .as_str()
            .ok_or_else(|| request.error(-32602, "missing MCP tool name"))?;
        let raw = name.ok_or_else(mismatch)?;
        let matches = if let Some(encoded) = raw
            .strip_prefix("=?base64?")
            .and_then(|s| s.strip_suffix("?="))
        {
            B64.decode(encoded)
                .is_ok_and(|bytes| bytes == expected.as_bytes())
        } else {
            raw == expected
        };
        if !matches {
            return Err(mismatch());
        }
    } else if name.is_some() {
        return Err(mismatch());
    }
    Ok(())
}

pub(super) async fn mcp_server_card(State(app): State<Application>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/mcp-server-card+json")],
        Json(json!({
            "name": "cobordum",
            "version": env!("CARGO_PKG_VERSION"),
            "endpoint": format!("{}/mcp", app.deps.config.public_url.trim_end_matches('/')),
            "tools_count": COBORDUM_MCP_SERVER_TOOLS.len(),
        })),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn modern_dispatch_requires_one_matching_value_for_each_header() {
        let body = json!({
            "jsonrpc":"2.0", "id":"req", "method":"tools/call",
            "params":{"name":"whoami","_meta":{
                "io.modelcontextprotocol/protocolVersion":MCP_PROTOCOL_LATEST,
                "io.modelcontextprotocol/clientCapabilities":{}
            }}
        });
        let request = McpRequest::parse(&body).unwrap();
        let mut headers = HeaderMap::new();
        let fields = [
            ("mcp-method", "tools/call"),
            ("mcp-name", "whoami"),
            ("mcp-protocol-version", MCP_PROTOCOL_LATEST),
        ];
        for (key, value) in fields {
            headers.insert(key, HeaderValue::from_static(value));
        }
        check_headers(&headers, &request).unwrap();
        for (key, value) in fields {
            let mut other = headers.clone();
            other.append(key, HeaderValue::from_static(value));
            for variant in ["duplicate", "absent", "mismatched"] {
                if variant == "absent" {
                    other.remove(key);
                } else if variant == "mismatched" {
                    other.insert(key, HeaderValue::from_static("other"));
                }
                let err = check_headers(&other, &request).unwrap_err();
                assert_eq!(err["id"], "req");
                assert_eq!(err["error"]["code"], -32020, "{variant} {key}");
            }
        }
        headers.insert("mcp-name", HeaderValue::from_static("=?base64?d2hvYW1p?="));
        check_headers(&headers, &request).unwrap();
        headers.insert("mcp-name", HeaderValue::from_static("=?base64?not-valid?="));
        assert!(check_headers(&headers, &request).is_err());
    }

    #[test]
    fn malformed_or_partial_metadata_cannot_be_a_legacy_request() {
        for meta in [
            json!({"io.modelcontextprotocol/clientInfo":{"name":"x","version":"1"}}),
            json!({"io.modelcontextprotocol/protocolVersion":MCP_PROTOCOL_LATEST}),
            json!({"io.modelcontextprotocol/clientCapabilities":{}}),
            json!({"io.modelcontextprotocol/protocolVersion":MCP_PROTOCOL_LATEST,
                   "io.modelcontextprotocol/clientCapabilities":[],
            }),
        ] {
            let body = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{
                "_meta":meta, "name":"whoami",
            }});
            assert_eq!(
                McpRequest::parse(&body).unwrap_err()["error"]["code"],
                -32602
            );
        }
    }

    #[test]
    fn origin_is_optional_and_must_match_the_public_origin_exactly_once() {
        let url = "https://example.test:443/base/";
        let mut headers = HeaderMap::new();
        assert!(origin_matches(&headers, url));
        let origin = HeaderValue::from_static("https://example.test");
        headers.insert(header::ORIGIN, origin.clone());
        assert!(origin_matches(&headers, url));
        assert!(!origin_matches(&headers, "https://example.test:9443"));
        headers.append(header::ORIGIN, origin);
        assert!(!origin_matches(&headers, url));
    }
}
