#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client() -> StreamableHttpMcpClient {
    StreamableHttpMcpClient::new(SsrfPolicy {
        allowlist: vec![],
        allow_loopback: true,
    })
    .unwrap()
}

/// A client that already negotiated the current version with this endpoint.
fn negotiated(url: &str) -> StreamableHttpMcpClient {
    let client = client();
    client.remember_version(url, Some(MCP_PROTOCOL_LATEST));
    client
}

async fn mock_response(response: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(response)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn rejects_uncorrelated_or_malformed_json_rpc_replies() {
    for frame in [
        json!({"jsonrpc":"2.0","id":9,"result":{"content":[]}}),
        json!({"jsonrpc":"2.0","id":"1","result":{"content":[]}}),
        json!({"jsonrpc":"2.0","result":{"content":[]}}),
        json!({"jsonrpc":"1.0","id":1,"result":{"content":[]}}),
        json!({"jsonrpc":"2.0","id":1,"result":{}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"content":{}, "isError":false}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"content":[], "isError":"yes"}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"content":[],"resultType":"input_required"}}),
        json!({"jsonrpc":"2.0","id":1,"result":{"content":[]}, "error":{"code":-32601,"message":"invalid"}}),
        json!({"jsonrpc":"2.0","id":9,"error":{"code":-32601,"message":"different request"}}),
    ] {
        let server = mock_response(ResponseTemplate::new(200).set_body_json(&frame)).await;
        assert!(
            negotiated(&server.uri())
                .call_tool(&server.uri(), None, "test", json!({}))
                .await
                .is_err(),
            "{frame}"
        );
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "{frame}"
        );
    }
}

#[tokio::test]
async fn unrelated_sse_response_cannot_complete_call() {
    let server = mock_response(ResponseTemplate::new(200).set_body_raw(
        "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n\n",
        "text/event-stream",
    ))
    .await;
    assert!(
        negotiated(&server.uri())
            .call_tool(&server.uri(), None, "test", json!({}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sse_call_completes_when_target_arrives_before_transport_eof() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0; 4096];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n")
            .await
            .unwrap();
        for part in [
            ": keepalive\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{}}\r\n\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\r\n",
            "data: \"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\r\n\r\n",
        ] {
            socket.write_all(part.as_bytes()).await.unwrap();
            tokio::task::yield_now().await;
        }
        let _ = socket.read_to_end(&mut Vec::new()).await;
    });
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        negotiated(&endpoint).call_tool(&endpoint, None, "test", json!({})),
    )
    .await;
    server.abort();
    let result = outcome
        .expect("MCP reply delayed until transport EOF")
        .unwrap();
    assert_eq!(result.content[0]["text"], "ok");
}

#[tokio::test]
async fn malformed_discovery_does_not_report_success() {
    for result in [
        json!({}),
        json!({"tools":{}}),
        json!({"tools":[],"supportedVersions":["unrecognized"]}),
        json!({"tools":[],"supportedVersions":[MCP_PROTOCOL_LATEST,null]}),
        json!({"tools":[{"name":""}]}),
        json!({"tools":[{"name":"ok","inputSchema":42}]}),
        json!({"tools":[{"name":"ok"},{"name":"ok"}]}),
    ] {
        let server = mock_response(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"result":result
        })))
        .await;
        assert!(
            client().discover_tools(&server.uri(), None).await.is_err(),
            "{result}"
        );
    }
}

#[tokio::test]
async fn discovery_rejects_repeated_cursor_instead_of_returning_partial_inventory() {
    let server = MockServer::start().await;
    Mock::given(body_partial_json(json!({"method":"server/discover"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":"more"}
        })))
        .mount(&server)
        .await;
    Mock::given(body_partial_json(json!({"method":"tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":2,"result":{"tools":[],"nextCursor":"more"}
        })))
        .mount(&server)
        .await;
    assert!(client().discover_tools(&server.uri(), None).await.is_err());
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn diagnostic_errors_do_not_include_remote_payload_or_endpoint_query() {
    for response in [
        ResponseTemplate::new(502).set_body_string("private-marker"),
        ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"private-marker"}
        })),
    ] {
        let server = mock_response(response).await;
        let error = client()
            .discover_tools(&server.uri(), None)
            .await
            .unwrap_err();
        assert!(!error.message.contains("private-marker"));
    }
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}?token=private-marker",
        socket.local_addr().unwrap()
    );
    drop(socket);
    let error = client().discover_tools(&endpoint, None).await.unwrap_err();
    assert!(!error.message.contains("private-marker"));
}

#[tokio::test]
async fn negotiated_metadata_and_ids_survive_modern_pagination() {
    let server = MockServer::start().await;
    Mock::given(body_partial_json(
        json!({"method":"server/discover", "id":1}),
    ))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc":"2.0","id":1,"result":{
            "resultType":"complete",
            "supportedVersions":[MCP_PROTOCOL_LATEST],
            "_meta":{"io.modelcontextprotocol/serverInfo":{
                "name":"testing","version":"2","websiteUrl":"https://example.invalid/"
            }},
            "capabilities":{"tools":{}}
        }
    })))
    .mount(&server)
    .await;
    Mock::given(body_partial_json(json!({"method":"tools/list", "id":2})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"first"}],"nextCursor":"afterFirst"}
        })))
        .mount(&server)
        .await;
    Mock::given(body_partial_json(
        json!({"method":"tools/list", "id":3, "params":{"cursor":"afterFirst"}}),
    ))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"last"}]}
    })))
    .mount(&server)
    .await;
    let discovery = client().discover_server(&server.uri(), None).await.unwrap();
    assert_eq!(
        discovery.protocol_version.as_deref(),
        Some(MCP_PROTOCOL_LATEST)
    );
    let info = discovery.server_info.unwrap();
    assert_eq!(info.name, "testing");
    assert_eq!(
        info.website_url.as_deref(),
        Some("https://example.invalid/")
    );
    assert_eq!(discovery.tools[1].name, "last");
    for (request, method) in server.received_requests().await.unwrap().into_iter().zip([
        "server/discover",
        "tools/list",
        "tools/list",
    ]) {
        assert_eq!(request.headers["mcp-method"], method);
        assert_eq!(request.headers["mcp-protocol-version"], MCP_PROTOCOL_LATEST);
        assert!(!request.headers.contains_key("mcp-name"));
        let body = request.body_json::<Value>().unwrap();
        let meta = &body["params"]["_meta"];
        assert_eq!(
            meta["io.modelcontextprotocol/protocolVersion"],
            MCP_PROTOCOL_LATEST
        );
        assert_eq!(
            meta["io.modelcontextprotocol/clientCapabilities"],
            json!({})
        );
        assert_eq!(
            meta["io.modelcontextprotocol/clientInfo"]["name"],
            "cobordum-mcp-client"
        );
    }
}

#[tokio::test]
async fn modern_tool_name_header_round_trips_non_ascii_and_literal_sentinels() {
    let server = mock_response(ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[]}
    })))
    .await;
    for name in ["echo", "café", "=?base64?YQ==?=", " padded "] {
        negotiated(&server.uri())
            .call_tool(&server.uri(), None, name, json!({}))
            .await
            .unwrap();
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 4);
    for (request, value) in requests.iter().zip([
        "echo",
        "=?base64?Y2Fmw6k=?=",
        "=?base64?PT9iYXNlNjQ/WVE9PT89?=",
        "=?base64?IHBhZGRlZCA=?=",
    ]) {
        assert_eq!(request.headers["mcp-method"], "tools/call");
        assert_eq!(request.headers["mcp-name"], value);
    }
}

#[tokio::test]
async fn discovery_enforces_one_byte_limit_across_pages() {
    let server = MockServer::start().await;
    for (id, method, cursor) in [(1, "server/discover", "more"), (2, "tools/list", "")] {
        Mock::given(body_partial_json(json!({"method":method,"id":id})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc":"2.0","id":id,"result":{"tools":[],"nextCursor":cursor}
            })))
            .mount(&server)
            .await;
    }
    let mut op = client().operation(&server.uri(), None).unwrap();
    op.remaining_bytes = 100;
    let error = op.discover().await.unwrap_err();
    assert!(error.message.contains("byte limit"));
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn rejects_unnegotiated_legacy_version_and_never_issues_tool_call() {
    let server = MockServer::start().await;
    Mock::given(body_partial_json(json!({"method":"server/discover"})))
        .respond_with(ResponseTemplate::new(405))
        .mount(&server)
        .await;
    Mock::given(body_partial_json(json!({"method":"initialize"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"result":{"protocolVersion":"unknown"}
        })))
        .mount(&server)
        .await;
    let error = client()
        .discover_server(&server.uri(), None)
        .await
        .unwrap_err();
    assert!(error.message.contains("protocol"));
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn failing_tools_cannot_trigger_retry_on_unauthorized_or_transport_error() {
    for status in [400, 401, 403, 404, 405, 429, 500, 503] {
        let server = mock_response(ResponseTemplate::new(status)).await;
        assert!(
            negotiated(&server.uri())
                .call_tool(&server.uri(), None, "test", json!({}))
                .await
                .is_err()
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn only_a_correlated_protocol_rejection_allows_a_second_tool_request() {
    for (status, id, code, version, can_retry) in [
        (400, 1, -32022, MCP_PROTOCOL_LEGACY, true),
        (404, 1, -32601, "", true),
        (400, 1, -32022, "unknown", false),
        (400, 2, -32022, MCP_PROTOCOL_LEGACY, false),
        (404, 2, -32601, "", false),
        (400, 1, -32602, "", false),
        (400, 1, -32020, "", false),
        (500, 1, -32601, "", false),
    ] {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::header(
            "mcp-protocol-version",
            MCP_PROTOCOL_LATEST,
        ))
        .respond_with(ResponseTemplate::new(status).set_body_json(json!({
            "jsonrpc":"2.0","id":id,"error":{"code":code,"message":"rejected",
                "data":{"supported":[version],"requested":MCP_PROTOCOL_LATEST}}
        })))
        .mount(&server)
        .await;
        for (method, result) in [
            (
                "initialize",
                Some(
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":MCP_PROTOCOL_LEGACY}}),
                ),
            ),
            ("notifications/initialized", None),
            (
                "tools/call",
                Some(json!({"jsonrpc":"2.0","id":2,"result":{"content":[]}})),
            ),
        ] {
            let reply = match result {
                Some(body) => ResponseTemplate::new(200).set_body_json(body),
                None => ResponseTemplate::new(202),
            };
            Mock::given(wiremock::matchers::header(
                "mcp-protocol-version",
                MCP_PROTOCOL_LEGACY,
            ))
            .and(body_partial_json(json!({"method":method})))
            .respond_with(reply)
            .mount(&server)
            .await;
        }
        let result = negotiated(&server.uri())
            .call_tool(&server.uri(), None, "write", json!({}))
            .await;
        assert_eq!(result.is_ok(), can_retry, "{status} {id} {code} {version}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), if can_retry { 4 } else { 1 });
        for req in &requests[1..] {
            assert!(!req.headers.contains_key("mcp-method"));
            assert!(
                req.body_json::<Value>().unwrap()["params"]
                    .get("_meta")
                    .is_none()
            );
        }
    }
}

#[tokio::test]
async fn oauth_exchange_is_bounded_and_propagates_only_protocol_results() {
    let form = [("code", "dummy"), ("grant_type", "authorization_code")];
    let success = mock_response(ResponseTemplate::new(200).set_body_json(json!({
        "access_token":"fake-token"
    })))
    .await;
    let token = client()
        .exchange_authorization_code(&success.uri(), &form)
        .await
        .unwrap();
    assert_eq!(token["access_token"], "fake-token");
    let requests = success.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].body,
        b"code=dummy&grant_type=authorization_code"
    );
    let oversized = mock_response(ResponseTemplate::new(200).set_body_json(json!({
        "access_token":"X".repeat(256*1024)
    })))
    .await;
    let err = client()
        .exchange_authorization_code(&oversized.uri(), &form)
        .await
        .unwrap_err();
    assert!(err.message.contains("256 KiB"));
    let disabled = StreamableHttpMcpClient::new(SsrfPolicy::default()).unwrap();
    assert!(
        disabled
            .exchange_authorization_code(&success.uri(), &form)
            .await
            .is_err()
    );
    assert_eq!(success.received_requests().await.unwrap().len(), 1);
}

#[test]
fn registry_matches_each_prefix_across_fields() {
    let registry = InMemoryMcpRegistry::with_defaults();
    assert_eq!(
        registry.search(Some("WEb exa"), 1, 0)[0].name,
        "ai.exa/search"
    );
    assert!(registry.search(Some("web unmatched"), 10, 0).is_empty());
    assert_eq!(registry.search(Some("mcp.exa"), 10, 0).len(), 1);
}

#[tokio::test]
async fn successful_replies_cannot_echo_project_credentials_into_tool_metadata_or_results() {
    let auth = Some("Bearer private-marker");
    let server = mock_response(ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup","description":"value private-marker"}]}
    }))).await;
    let err = client()
        .discover_tools(&server.uri(), auth)
        .await
        .unwrap_err();
    assert!(!err.message.contains("private-marker"));
    let server = mock_response(ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"private-marker"}]}
    })))
    .await;
    let err = negotiated(&server.uri())
        .call_tool(&server.uri(), auth, "lookup", json!({}))
        .await
        .unwrap_err();
    assert!(!err.message.contains("private-marker"));
}

/// Like servers built with the TypeScript SDK: a request outside a session
/// gets HTTP 400 with a null ID.
async fn session_server(rejection: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    let reply = |id: u64, result: Value| {
        ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":id,"result":result}))
    };
    let session = || wiremock::matchers::header("mcp-session-id", "s1");
    Mock::given(body_partial_json(json!({"method":"initialize"})))
        .respond_with(
            reply(1, json!({"protocolVersion":MCP_PROTOCOL_LEGACY}))
                .insert_header("mcp-session-id", "s1"),
        )
        .mount(&server)
        .await;
    for (method, response) in [
        ("notifications/initialized", ResponseTemplate::new(202)),
        ("tools/list", reply(2, json!({"tools":[{"name":"echo"}]}))),
        ("tools/call", reply(2, json!({"content":[]}))),
    ] {
        Mock::given(body_partial_json(json!({"method":method})))
            .and(session())
            .respond_with(response)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .respond_with(rejection)
        .with_priority(10)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(session())
        .respond_with(ResponseTemplate::new(405))
        .mount(&server)
        .await;
    server
}

/// 2025-11-25 recommends to open a stream with an ID and empty data.
#[tokio::test]
async fn an_empty_first_event_does_not_end_the_stream() {
    let server = MockServer::start().await;
    let stream = |id: u64, result: Value| {
        let reply = json!({"jsonrpc":"2.0","id":id,"result":result});
        let events = format!("id: 0\nretry: 3000\ndata: \n\nid: 1\ndata:\n\ndata: {reply}\n\n");
        ResponseTemplate::new(200).set_body_raw(events, "text/event-stream")
    };
    for (method, reply) in [
        ("server/discover", ResponseTemplate::new(404)),
        ("notifications/initialized", ResponseTemplate::new(202)),
        (
            "initialize",
            stream(1, json!({"protocolVersion":MCP_PROTOCOL_LEGACY})),
        ),
        ("tools/list", stream(2, json!({"tools":[{"name":"echo"}]}))),
        ("tools/call", stream(2, json!({"content":[]}))),
    ] {
        Mock::given(body_partial_json(json!({"method":method})))
            .respond_with(reply)
            .mount(&server)
            .await;
    }
    let tools = client().discover_tools(&server.uri(), None).await.unwrap();
    assert_eq!(tools[0].name, "echo");
    client()
        .call_tool(&server.uri(), None, "echo", json!({}))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_session_ends_after_its_call() {
    let server = session_server(ResponseTemplate::new(400)).await;
    let auth = Some("Bearer t0ken");
    client()
        .call_tool(&server.uri(), auth, "echo", json!({}))
        .await
        .unwrap();
    for _ in 0..200 {
        let requests = server.received_requests().await.unwrap();
        if let Some(end) = requests.iter().find(|r| r.method.as_str() == "DELETE") {
            assert_eq!(end.headers["mcp-session-id"], "s1");
            assert_eq!(end.headers["authorization"], "Bearer t0ken");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the session was left open");
}

#[tokio::test]
async fn tools_of_a_session_server_can_be_listed_and_called() {
    for rejection in [
        ResponseTemplate::new(400).set_body_json(json!({
            "jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request"}
        })),
        ResponseTemplate::new(400).set_body_string("no session"),
        ResponseTemplate::new(422).set_body_string("expect initialize request"),
        ResponseTemplate::new(400).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Bad Request"}
        })),
    ] {
        let server = session_server(rejection).await;
        let url = server.uri();
        let methods = async || {
            let requests = server.received_requests().await.unwrap();
            requests
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .map(|r| r.body_json::<Value>().unwrap()["method"].clone())
                .collect::<Vec<_>>()
        };
        // Another process may have listed the tools.
        let fresh = client();
        fresh
            .call_tool(&url, None, "echo", json!({}))
            .await
            .unwrap();
        let call = ["initialize", "notifications/initialized", "tools/call"];
        assert_eq!(methods().await[0], "server/discover");
        assert_eq!(methods().await[1..], call);
        fresh
            .call_tool(&url, None, "echo", json!({}))
            .await
            .unwrap();
        assert_eq!(methods().await[4..], call);

        let listed = client();
        let tools = listed.discover_tools(&url, None).await.unwrap();
        assert_eq!(tools[0].name, "echo");
        server.reset().await;
        // After an upgrade the first call fails, and the next one asks again.
        Mock::given(body_partial_json(json!({"method":"server/discover"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc":"2.0","id":1,
                "result":{"supportedVersions":[MCP_PROTOCOL_LATEST],"capabilities":{}}
            })))
            .mount(&server)
            .await;
        Mock::given(body_partial_json(json!({"method":"tools/call"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc":"2.0","id":2,"result":{"content":[]}
            })))
            .mount(&server)
            .await;
        assert!(
            listed
                .call_tool(&url, None, "echo", json!({}))
                .await
                .is_err()
        );
        assert!(
            listed
                .call_tool(&url, None, "echo", json!({}))
                .await
                .is_ok()
        );
    }
}
