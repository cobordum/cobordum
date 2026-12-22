//! Manually seed a pool allocation and a process in disposable SQLite.
//! These tests do not start a provider, a model or a process.
use super::*;
use cobordum_app::platform_service::{DaemonUpdate, KIND_DAEMON_RUNTIME};
use cobordum_domain::agent_config::ConfigSourceFormat;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The loopback replay in `review/http_contracts.py` reaches only the errors of
/// these operations. Compare their successful fields and headers with the
/// OpenAPI document here.
fn assert_documented(method: &str, path: &str, status: &str, headers: &HeaderMap, body: &Value) {
    let spec: Value =
        serde_yaml::from_str(include_str!("../../../../api/openapi/openapi.yaml")).unwrap();
    let response = &spec["paths"][path][method]["responses"][status];
    let content = response["content"].as_object().unwrap();
    let kind = headers["content-type"].to_str().unwrap();
    assert!(content.contains_key(kind) || content.contains_key("*/*"));
    for (name, _) in response["headers"].as_object().into_iter().flatten() {
        assert!(headers.contains_key(name), "missing header {name}");
    }
    let Some(reference) = content
        .get("application/json")
        .and_then(|json| json["schema"]["$ref"].as_str())
    else {
        return;
    };
    let schema = spec.pointer(&reference[1..]).unwrap();
    assert_eq!(schema["additionalProperties"], false);
    let required: BTreeSet<_> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    let documented: BTreeSet<_> = schema["properties"].as_object().unwrap().keys().collect();
    let actual: BTreeSet<_> = body.as_object().unwrap().keys().collect();
    assert!(actual.is_subset(&documented), "undocumented field");
    assert!(
        required.iter().all(|name| body.get(name).is_some()),
        "missing field"
    );
}

#[tokio::test]
async fn sleep_ends_the_session_and_a_late_socket_close_leaves_the_machine_asleep() {
    let (addr, app) = spawn_server(true).await;
    let (uid, _, org, _, _) = setup_user_org_project(&app, "sleep@example.org").await;
    let org = PublicId::parse(IdKind::Organization, &org).unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    let (machine, _, token) = app
        .platform
        .create_machine_and_daemon_token(&ctx, org, "pool-host")
        .await
        .unwrap();
    let mid = machine.id.encode();
    let mut row = app
        .deps
        .resources
        .get(KIND_MACHINE, &mid)
        .await
        .unwrap()
        .unwrap();
    row.payload["kind"] = json!("pool");
    row.payload["machine_pool_id"] = json!(PublicId::new(IdKind::MachinePool));
    row.payload["provider_resource_id"] = json!("synthetic");
    row.payload["allocation"] = json!({
        "provider":"arker","cpu":1,"memory_mb":1024,
        "project_machine_pool_grant_id":PublicId::new(IdKind::ProjectMachinePoolGrant)
    });
    app.deps.resources.upsert(row).await.unwrap();

    let base = format!("http://{addr}/api/v1/daemon/runtimes");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let registration = client
        .post(&base)
        .bearer_auth(&token)
        .json(&json!({"daemon_instance_id":Uuid::now_v7(),"daemon_version":"1","processes":[]}))
        .send()
        .await
        .unwrap();
    assert_eq!(registration.status(), 201);
    let body: Value = registration.json().await.unwrap();
    let rt = PublicId::parse(
        IdKind::DaemonRuntime,
        body["runtime"]["id"].as_str().unwrap(),
    )
    .unwrap();
    let sleep = || {
        client
            .post(format!("{base}/{rt}/sleep"))
            .bearer_auth(&token)
            .send()
    };
    let missing_url = sleep().await.unwrap();
    assert_eq!(missing_url.status(), 409);
    assert_eq!(
        missing_url.json::<Value>().await.unwrap()["code"],
        "not_wake_capable"
    );

    let mut online = app
        .deps
        .resources
        .get(KIND_MACHINE, &mid)
        .await
        .unwrap()
        .unwrap();
    online.payload["sandbox_url"] = json!(format!("http://{addr}/fixture"));
    app.deps.resources.upsert(online).await.unwrap();
    let asleep = sleep().await.unwrap();
    assert_eq!(asleep.status(), 200);
    let headers = asleep.headers().clone();
    let ended: Value = asleep.json().await.unwrap();
    assert_documented(
        "post",
        "/daemon/runtimes/{runtimeID}/sleep",
        "200",
        &headers,
        &ended,
    );
    assert_eq!(ended["id"], rt.encode());
    assert_eq!(ended["state"], "ended");
    assert_eq!(ended["state_reason_code"], "sleep");
    assert!(ended["ended_at"].is_string());

    // Simulate the exact finalizer run by handle_daemon_socket after unregister.
    let auth = app
        .auth_org
        .authenticate_bearer(&token, "/api/v1/daemon/runtimes")
        .await
        .unwrap();
    let session = app
        .platform
        .update_daemon_runtime(&auth, rt, DaemonUpdate::End("websocket_disconnected"))
        .await
        .unwrap();
    assert_eq!(session.payload["end_reason"], "sleep");
    for kind in [KIND_MACHINE, KIND_DAEMON_RUNTIME] {
        let current = app.deps.resources.get(kind, &mid).await.unwrap().unwrap();
        assert_eq!(current.state.as_deref(), Some("sleeping"));
    }
    let retry = client
        .post(format!("{base}/{rt}/end"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(retry, ended);
}

async fn process_fixture() -> (String, String) {
    let (addr, app) = spawn_server(true).await;
    let (uid, _, org, project, _) = setup_user_org_project(&app, "git-test@example.org").await;
    let org = PublicId::parse(IdKind::Organization, &org).unwrap();
    let project = PublicId::parse(IdKind::Project, &project).unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    let (machine, _, token) = app
        .platform
        .create_machine_and_daemon_token(&ctx, org, "git-host")
        .await
        .unwrap();
    let source = r#"
instruction: fixture
model: {provider_config: local-ollama, name: sample}
git_credentials: {integration: example, read_only: true, repository_ids: [1]}
"#;
    let config = app
        .agent_runtime
        .create_agent_config(&ctx, org, project, source, ConfigSourceFormat::Yaml)
        .await
        .unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, config.id, None, None, None, None, false)
        .await
        .unwrap();
    let id = PublicId::new(IdKind::Process);
    let now = app.deps.clock.now();
    app.deps.resources.upsert(StoredResource {
        id: id.encode(), kind: KIND_PROCESS.into(), name: None, state: Some("running".into()),
        org_id: Some(org.encode()), project_id: Some(project.encode()), parent_id: Some(agent.id.encode()),
        created_at: now, updated_at: now, deleted_at: None,
        payload: json!({"id":id,"machine_id":machine.id,"agent_id":agent.id,"org_id":org,"project_id":project,
            "state":"running","command":"fixture","output_buffer":"","created_at":now,"updated_at":now}),
    }).await.unwrap();
    (format!("http://{addr}/api/v1/daemon/processes/{id}"), token)
}

#[tokio::test]
async fn configured_git_scope_requires_an_installation_token_issuer() {
    let (base, token) = process_fixture().await;
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{base}/git-credentials"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    let result: Value = response.json().await.unwrap();
    assert_eq!(result["code"], "service_unavailable");
    assert!(result.get("token").is_none() && result.get("password").is_none());
}

#[tokio::test]
async fn daemon_download_defaults_to_latest_and_can_select_an_earlier_artifact() {
    let (base, token) = process_fixture().await;
    let url = format!("{base}/file");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let upload = || {
        client
            .post(&url)
            .bearer_auth(&token)
            .header("Content-Type", "application/octet-stream")
    };
    let get = || client.get(&url).bearer_auth(&token);
    assert_eq!(upload().send().await.unwrap().status(), 400);
    assert_eq!(get().send().await.unwrap().status(), 404);
    let mut ids = Vec::new();
    for data in [b"\x00\xff".as_slice(), b"second"] {
        let response = upload()
            .query(&[("filename", "payload.bin")])
            .body(data)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
        let headers = response.headers().clone();
        let item: Value = response.json().await.unwrap();
        let path = "/daemon/processes/{processID}/file";
        assert_documented("post", path, "201", &headers, &item);
        let id = item["artifact_id"].as_str().unwrap();
        assert_eq!(item["path"], format!("/artifacts/{id}"));
        assert_eq!(item["size_bytes"], data.len());
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(data)));
        assert_eq!(item["digest"], digest);
        let latest = get().send().await.unwrap();
        assert_eq!(latest.status(), 200);
        assert_documented("get", path, "200", latest.headers(), &Value::Null);
        assert_eq!(latest.headers()["etag"], format!("\"{digest}\""));
        assert_eq!(latest.headers()["x-cobordum-file-digest"], digest);
        assert_eq!(latest.bytes().await.unwrap().as_ref(), data);
        ids.push(id.to_owned());
    }
    assert_ne!(ids[0], ids[1]);
    let earlier = get()
        .query(&[("artifact_id", &ids[0])])
        .send()
        .await
        .unwrap();
    assert_eq!(earlier.status(), 200);
    assert_eq!(earlier.bytes().await.unwrap().as_ref(), b"\x00\xff");
}

#[tokio::test]
async fn a_superseded_session_is_closed_even_if_it_stays_silent() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let (addr, app) = spawn_server(true).await;
    let (uid, _, org, _, _) = setup_user_org_project(&app, "silent@example.org").await;
    let org = PublicId::parse(IdKind::Organization, &org).unwrap();
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    let (_, _, token) = app
        .platform
        .create_machine_and_daemon_token(&ctx, org, "laptop")
        .await
        .unwrap();
    let connect = async || {
        let runtime: Value = reqwest::Client::new()
            .post(format!("http://{addr}/api/v1/daemon/runtimes"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = runtime["runtime"]["id"].as_str().unwrap();
        let mut request = format!("ws://{addr}/api/v1/daemon/runtimes/{id}/socket")
            .into_client_request()
            .unwrap();
        let bearer = format!("Bearer {token}").parse().unwrap();
        request.headers_mut().insert("Authorization", bearer);
        tokio_tungstenite::connect_async(request).await.unwrap().0
    };
    let mut first = connect().await;
    let mut second = connect().await;
    let wait = std::time::Duration::from_secs(15);
    let closed = tokio::time::timeout(wait, first.next()).await;
    assert!(!matches!(closed.unwrap(), Some(Ok(message)) if !message.is_close()));
    let open = std::time::Duration::from_millis(100);
    assert!(tokio::time::timeout(open, second.next()).await.is_err());
}
