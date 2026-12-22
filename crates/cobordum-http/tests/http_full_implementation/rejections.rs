//! Request extraction must preserve the status and the shared JSON envelope
//! without including any rejected body, query or header values.
use super::*;
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};

const MARKER: &str = "private-test-value";

async fn rejection(req: RequestBuilder, status: u16, code: &str, credential: &str) {
    let resp = req.bearer_auth(credential).send().await.unwrap();
    assert_eq!(resp.status(), status);
    assert_eq!(resp.headers()["content-type"], "application/json");
    assert!(resp.headers().contains_key("traceparent"));
    let body = resp.text().await.unwrap();
    assert!(!body.contains(MARKER) && !body.contains(credential));
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["code"], code);
    assert!(!json["error"].as_str().unwrap().is_empty());
    assert_eq!(json.as_object().unwrap().len(), 2);
}

#[tokio::test]
async fn v1_extractor_errors_use_the_public_error_shape_without_echoing_input() {
    let (addr, app) = spawn_server(true).await;
    let (_, pat, org, _, _) = setup_user_org_project(&app, "requests@example.org").await;
    let client = Client::new();
    let orgs = format!("http://{addr}/api/v1/orgs");
    let members = format!("{orgs}/{org}/members");
    rejection(
        client.get(format!("{members}?limit={MARKER}")),
        400,
        "invalid_request",
        &pat,
    )
    .await;
    rejection(
        client
            .post(&orgs)
            .header("content-type", "application/json")
            .body(format!("{{\"name\":\"{MARKER}\"")),
        400,
        "invalid_request",
        &pat,
    )
    .await;
    rejection(
        client
            .post(&orgs)
            .json(&json!({"name":"Example", (MARKER):true})),
        422,
        "unprocessable",
        &pat,
    )
    .await;
    rejection(
        client
            .post(&orgs)
            .header("content-type", "text/plain")
            .body(MARKER),
        415,
        "unsupported_media_type",
        &pat,
    )
    .await;
    rejection(
        client
            .post(&orgs)
            .json(&json!({"name":"x".repeat(2*1024*1024)})),
        413,
        "request_too_large",
        &pat,
    )
    .await;

    // A valid query that fails domain validation already has a typed error.
    rejection(
        client.get(format!("{members}?limit=0")),
        400,
        "validation_failed",
        &pat,
    )
    .await;
    let public = client
        .post(format!("http://{addr}/api/auth/signup"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(public.status(), 422);
    assert!(
        public.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
}

#[tokio::test]
async fn client_chosen_paths_and_methods_never_become_metric_labels() {
    let (addr, app) = spawn_server(true).await;
    let client = Client::new();
    for path in ["/scan-one", "/api/v1/scan-two"] {
        let missing = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), 404);
    }
    let method = reqwest::Method::from_bytes(b"SCANNER").unwrap();
    client
        .request(method, format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    let text = app.deps.metrics.render_prometheus();
    assert!(text.contains("route=\"unmatched\"") && text.contains("method=\"OTHER\""));
    assert!(!text.contains("scan-") && !text.contains("SCANNER"));
}
