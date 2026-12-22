#![allow(clippy::unwrap_used)]
use super::*;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn adapter() -> HttpWebAccessAdapter {
    HttpWebAccessAdapter::new(
        SsrfPolicy {
            allow_loopback: true,
            allowlist: vec![],
        },
        Some("private-marker".to_owned()),
    )
    .unwrap()
}

#[test]
fn web_adapter_debug_omits_api_keys() {
    assert!(!format!("{:?}", adapter()).contains("private-marker"));
}

#[tokio::test]
async fn upstream_diagnostic_omits_response_body_and_url_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(400).set_body_string("private-marker"))
        .mount(&server)
        .await;
    let err = adapter()
        .web_fetch(&server.uri(), "text", 5)
        .await
        .unwrap_err();
    assert!(err.message.contains("400"));
    assert!(!err.message.contains("private-marker"));

    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}?token=private-marker",
        socket.local_addr().unwrap()
    );
    drop(socket);
    let error = adapter().web_fetch(&endpoint, "text", 5).await.unwrap_err();
    assert!(!error.message.contains("private-marker"));
}

#[tokio::test]
async fn fetch_respects_a_cumulative_deadline_over_redirects() {
    let server = MockServer::start().await;
    for (from, to) in [("/start", "/middle"), ("/middle", "/end")] {
        Mock::given(method("GET"))
            .and(path(from))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", to)
                    .set_delay(Duration::from_millis(650)),
            )
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/end"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let error = adapter()
        .web_fetch(&format!("{}/start", server.uri()), "text", 1)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamUnavailable);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn disallowed_redirect_is_rejected_before_the_next_request() {
    let source = MockServer::start().await;
    let destination = MockServer::start().await;
    let target = destination.uri().replace("127.0.0.1", "localhost");
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", target.as_str()))
        .mount(&source)
        .await;
    let policy = GuardrailPolicy {
        blocked_domains: vec!["localhost".to_owned()],
        ..Default::default()
    };
    let err = adapter()
        .web_fetch_with_policy(&source.uri(), "text", 5, &policy)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    assert_eq!(source.received_requests().await.unwrap().len(), 1);
    assert!(destination.received_requests().await.unwrap().is_empty());
}

#[test]
fn rejects_malformed_search_bodies_and_enforces_requested_count() {
    for invalid in [
        r#"{}"#,
        r#"{"results":[{}]}"#,
        r#"{"results":[{"url":"invalid"}]}"#,
    ] {
        assert!(parse_search_results(invalid.as_bytes(), 5).is_err());
    }
    let body = serde_json::json!({"results":[
        {"url":"https://example.invalid/", "title":"First", "text":"α".repeat(3001)},
        {"url":"https://example.invalid/another"}
    ]});
    let results = parse_search_results(body.to_string().as_bytes(), 1).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].snippet.chars().count(), 3000);
}

#[test]
fn html_metadata_and_body_have_independent_utf8_limits() {
    let bytes = format!(
        "<title>{}</title>{}",
        "α".repeat(2000),
        "文".repeat(MAX_EXTRACTED_CHARS + 1)
    );
    let page = extract_page(
        Url::parse("https://example.invalid/").unwrap(),
        "text/html".to_owned(),
        "text",
        bytes.into_bytes(),
    );
    assert_eq!(page.content.chars().count(), MAX_EXTRACTED_CHARS);
    assert_eq!(page.title.unwrap().chars().count(), 1024);
    assert!(page.truncated);
}
