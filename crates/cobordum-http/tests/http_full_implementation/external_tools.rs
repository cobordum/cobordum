use super::*;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn mcp_discovery_honors_typed_auth_and_scope_and_legacy_secret_id() {
    let (addr, app) = spawn_server(true).await;
    let (user, token, org, project, _) = setup_user_org_project(&app, "preview@example.com").await;
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user, true)
        .await
        .unwrap();
    let oid = PublicId::parse(IdKind::Organization, &org).unwrap();
    let pid = PublicId::parse(IdKind::Project, &project).unwrap();
    use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
    let project_token = app
        .secret_skill_memory
        .create_secret(
            &ctx,
            oid,
            "preview-token",
            SecretKind::Generic,
            SecretOwnerKind::Project,
            Some(pid),
            [("value".to_owned(), "Bearer dummy-token".to_owned())].into(),
            json!({}),
        )
        .await
        .unwrap();
    let private_token = app
        .secret_skill_memory
        .create_secret(
            &ctx,
            oid,
            "private-token",
            SecretKind::Generic,
            SecretOwnerKind::User,
            None,
            [("value".to_owned(), "dummy-token".to_owned())].into(),
            json!({}),
        )
        .await
        .unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(header("Authorization","Bearer dummy-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"stub","version":"1"},"tools":[{"name":"lookup"}]}
        }))).mount(&server).await;
    let client = reqwest::Client::new();
    let preview = |body: Value| {
        client
            .post(format!(
                "http://{addr}/api/v1/orgs/{org}/projects/{project}/mcp-servers/tools"
            ))
            .bearer_auth(&token)
            .json(&body)
            .send()
    };
    for body in [
        json!({"url":server.uri(),"auth":{"type":"bearer","secret_id":project_token.id}}),
        json!({"url":server.uri(),"auth_secret_id":project_token.id}),
    ] {
        let response = preview(body).await.unwrap();
        assert_eq!(response.status(), 200);
        let value: Value = response.json().await.unwrap();
        assert_eq!(value["protocol_version"], "2026-07-28");
        assert_eq!(value["server_info"]["name"], "stub");
        assert_eq!(value["tools"][0]["input_schema"]["type"], "object");
        assert!(!value.to_string().contains("dummy-token"));
    }
    for body in [
        json!({"url":server.uri(),"auth":{"type":"oauth","secret_id":project_token.id}}),
        json!({"url":server.uri(),"auth":{"type":"bearer","secret_id":private_token.id}}),
        json!({"url":server.uri(),"auth":{"type":"none"},"auth_secret_id":project_token.id}),
        json!({"url":server.uri(),"auth":{"type":"sigv4","secret_id":project_token.id}}),
    ] {
        assert!(preview(body).await.unwrap().status().is_client_error());
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn mcp_oauth_project_credential_is_bound_to_its_target_and_callback_is_single_use() {
    let (addr, app) = spawn_server(true).await;
    let (_, token, org, project, _) = setup_user_org_project(&app, "mcp-owner@example.com").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "access_token":"fake-access-token","token_type":"Bearer"
                }))
                .set_delay(std::time::Duration::from_millis(80)),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(header("Authorization", "Bearer fake-access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc":"2.0","id":1,"result":{"tools":[]}
        })))
        .mount(&server)
        .await;
    let client = reqwest::Client::new();
    let base = format!("http://{addr}/api/v1/orgs/{org}");
    let target = format!("{}/mcp", server.uri());
    let flow = client.post(format!("{base}/secrets/mcp-oauth")).bearer_auth(&token)
        .json(&json!({"mcp_url":target, "name":"project-oauth", "owner":{"kind":"project","project_id":project}}))
        .send().await.unwrap();
    assert_eq!(flow.status(), 201);
    let flow: Value = flow.json().await.unwrap();
    let state = flow["state"].as_str().unwrap();
    let callback = || {
        client
            .get(format!(
                "http://{addr}/api/mcp-oauth/callback?state={state}&code=dummy"
            ))
            .bearer_auth(&token)
            .send()
    };
    let (a, b) = tokio::join!(callback(), callback());
    let (a, b) = (a.unwrap(), b.unwrap());
    let (success, conflict) = if a.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(success.status(), 200);
    assert_eq!(conflict.status(), 409);
    let result: Value = success.json().await.unwrap();
    assert_eq!(result["secret"]["owner_project_id"], project);
    assert!(!result.to_string().contains("fake-access-token"));
    let preview = |url: &str| {
        client
            .post(format!("{base}/projects/{project}/mcp-servers/tools"))
            .bearer_auth(&token)
            .json(&json!({"url":url,"auth":{"type":"oauth","secret_id":result["secret"]["id"]}}))
            .send()
    };
    assert_eq!(preview(&target).await.unwrap().status(), 200);
    assert_eq!(
        preview(&format!("{}/other", server.uri()))
            .await
            .unwrap()
            .status(),
        403
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].url.path(), "/token");
    assert_eq!(requests[1].url.path(), "/mcp");
}

#[tokio::test]
async fn mcp_registry_honors_scoped_cursors_and_remote_url_filters() {
    let (addr, _) = spawn_server(true).await;
    let endpoint = format!("http://{addr}/api/v1/mcp-servers");
    let client = reqwest::Client::new();
    let first: Value = client
        .get(&endpoint)
        .query(&[("limit", "1")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["data"][0]["name"], "ai.exa/search");
    let cursor = first["next_cursor"].as_str().unwrap();
    let last: Value = client
        .get(&endpoint)
        .query(&[("cursor", cursor)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(last["data"][0]["name"], "dev.cobordum/cobordum");
    assert!(last["next_cursor"].is_null());
    let bad = client
        .get(&endpoint)
        .query(&[("cursor", cursor), ("q", "another")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    let exact: Value = client
        .get(&endpoint)
        .query(&[("remote_url", "MCP.EXA.AI/mcp/")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exact["data"].as_array().unwrap().len(), 1);
    assert_eq!(exact["data"][0]["remotes"][0]["type"], "streamable-http");
    assert_eq!(exact["servers"][0]["remote_url"], "https://mcp.exa.ai/mcp");
}
