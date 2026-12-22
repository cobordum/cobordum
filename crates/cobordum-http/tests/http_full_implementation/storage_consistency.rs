use super::*;
use chrono::{DateTime, Utc};
use cobordum_domain::audit::{
    AuditCategory, AuditCheckpoint, AuditEntry, AuditOutcome, AuditRecordInput,
};
use cobordum_domain::error::DomainResult;
use cobordum_domain::rbac::AuthContext;
use cobordum_domain::sandbox_contract::TaintLevel;
use cobordum_ports::storage::AuditLogPort;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[tokio::test]
async fn maintenance_reports_the_whole_backlog_beyond_one_worker_page() {
    let (_, app) = spawn_server(true).await;
    let now = app.deps.clock.now();
    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    let mut tx = app.deps.resources.begin_resource_write().await.unwrap();
    // The 401 old terminal rows share a timestamp across three pages.
    let old = now - chrono::Duration::days(8);
    for i in 0..1403 {
        let (state, updated_at) = match i {
            0..=1000 => ("received", now),
            1001 => ("resolved", now),
            _ => (["resolved", "consumed", "canceled"][(i - 1002) % 3], old),
        };
        tx.insert(&StoredResource {
            id: PublicId::new(IdKind::AgentInput).encode(),
            org_id: Some(org.encode()),
            project_id: Some(project.encode()),
            parent_id: Some(PublicId::new(IdKind::Agent).encode()),
            kind: "agent_input".to_owned(),
            name: None,
            state: Some(state.to_owned()),
            payload: json!({"state":state}),
            created_at: old,
            updated_at,
            deleted_at: None,
        })
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let report = app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(report["pending_agent_backlog"], 1001);
    assert_eq!(report["jobs"]["sample_agent_backlog"], 1001);
    assert_eq!(report["jobs"]["cleanup_completed_inbox"], 268);
    assert_eq!(report["jobs"]["cleanup_deleted_inbox"], 133);
    assert_eq!(
        app.deps
            .resources
            .count_live("agent_input", Some("resolved"))
            .await
            .unwrap(),
        1
    );
}

struct Fixture {
    app: Application,
    ctx: AuthContext,
    org: PublicId,
    project: PublicId,
    root: PublicId,
    url: String,
    pat: String,
    client: reqwest::Client,
}

impl Fixture {
    async fn new() -> Self {
        Self::at(spawn_server(true).await).await
    }

    async fn at((addr, app): (std::net::SocketAddr, Application)) -> Self {
        let (user, pat, org, project, _) =
            setup_user_org_project(&app, &format!("{}@example.org", Uuid::new_v4())).await;
        let client = reqwest::Client::new();
        let base = format!("http://{addr}/api/v1/orgs/{org}");
        let resp: Value = client
            .post(format!("{base}/assistant-agents"))
            .bearer_auth(&pat)
            .json(&json!({"project_id": project, "name": "Queue fixture"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let agent = resp["agent"]["id"].as_str().unwrap();
        let ctx = app
            .auth_org
            .build_auth_context(PrincipalKind::User, user, true)
            .await
            .unwrap();
        Self {
            url: format!("{base}/projects/{project}/agents/{agent}/inputs"),
            org: PublicId::parse(IdKind::Organization, &org).unwrap(),
            project: PublicId::parse(IdKind::Project, &project).unwrap(),
            root: PublicId::parse(IdKind::Agent, agent).unwrap(),
            app,
            ctx,
            client,
            pat,
        }
    }

    async fn hold_turn(&self) {
        self.app
            .deps
            .events
            .try_acquire_runtime_lock(self.root, "fixture", 90)
            .await
            .unwrap()
            .unwrap();
    }

    async fn create(&self, key: &str, schedule: Option<DateTime<Utc>>, status: u16) -> Value {
        let response = self
            .client
            .post(&self.url)
            .bearer_auth(&self.pat)
            .header("Idempotency-Key", key)
            .json(&json!({"message":key, "scheduled_for":schedule}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response.json::<Value>().await.unwrap()["agent_input"].take()
    }

    async fn edit(&self, id: &str, action: &str, body: Value) -> u16 {
        self.client
            .post(format!("{}/{id}/{action}", self.url))
            .bearer_auth(&self.pat)
            .json(&body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    async fn backlog(&self) -> Vec<String> {
        let response: Value = self
            .client
            .get(format!("{}/backlog", self.url))
            .bearer_auth(&self.pat)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        response["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["input_idempotency_key"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[tokio::test]
async fn api_waiting_order_and_replays_survive_mode_edits() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    let a = f.create("a", None, 201).await;
    let b = f.create("b", None, 201).await;
    let c = f.create("c", None, 201).await;
    let aid = a["id"].as_str().unwrap();
    let bid = b["id"].as_str().unwrap();
    let cid = c["id"].as_str().unwrap();

    assert_eq!(
        f.edit(
            aid,
            "move",
            json!({"position":"after","anchor_input_id":bid})
        )
        .await,
        200
    );
    assert_eq!(f.backlog().await, ["b", "a", "c"]);
    assert_eq!(
        f.edit(
            cid,
            "move",
            json!({"position":"before","anchor_input_id":aid})
        )
        .await,
        200
    );
    assert_eq!(f.backlog().await, ["b", "c", "a"]);
    assert_eq!(
        f.edit(
            cid,
            "move",
            json!({"position":"front","after_input_id":bid})
        )
        .await,
        400
    );
    assert_eq!(f.edit(cid, "move", json!({"position":"after"})).await, 400);
    assert_eq!(
        f.edit(cid, "move", json!({"before_input_id":cid})).await,
        400
    );
    assert_eq!(f.create("c", None, 200).await["id"], cid);

    assert_eq!(
        f.edit(
            cid,
            "promote_to_steering",
            json!({"cancel_open_interactions":true})
        )
        .await,
        200
    );
    assert_eq!(f.backlog().await, ["c", "b", "a"]);
    let original = f.create("c", None, 200).await;
    assert_eq!(original["id"], cid);
    assert_eq!(original["delivery_mode"], "steering");
    assert_eq!(
        f.edit(cid, "move", json!({"after_input_id":aid})).await,
        404
    );
    assert_eq!(f.edit(cid, "demote_to_queued", json!({})).await, 200);
    assert_eq!(f.backlog().await, ["b", "a", "c"]);
    assert_eq!(f.create("c", None, 200).await["delivery_mode"], "queued");
}

#[tokio::test]
async fn api_schedules_follow_received_inputs_and_cancel_loses_to_claim() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    let now = f.app.deps.clock.now();
    let later = now + chrono::Duration::days(2);
    let sooner = now + chrono::Duration::days(1);
    let scheduled = f.create("later", Some(later), 201).await;
    let id = scheduled["id"].as_str().unwrap();
    assert_eq!(f.create("later", Some(later), 200).await["id"], id);
    f.create("sooner", Some(sooner), 201).await;
    let queued = f.create("now", None, 201).await;
    let ready_id = queued["id"].as_str().unwrap();
    assert_eq!(f.backlog().await, ["now", "sooner", "later"]);
    assert_eq!(f.edit(id, "move", json!({"position":"front"})).await, 409);
    assert_eq!(f.edit(id, "cancel", json!({})).await, 200);
    assert_eq!(f.edit(id, "cancel", json!({})).await, 409);
    assert_eq!(
        f.create("later", Some(later), 200).await["state"],
        "canceled"
    );

    f.app
        .deps
        .resources
        .claim_input(ready_id, &f.root.encode(), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.edit(ready_id, "cancel", json!({})).await, 409);
    assert_eq!(
        f.edit(ready_id, "promote_to_steering", json!({})).await,
        409
    );
    assert_eq!(f.create("now", None, 200).await["state"], "resolved");
    assert_eq!(f.backlog().await, ["sooner"]);
}

async fn record_audit(app: &Application) {
    app.audit
        .record(
            None,
            None,
            None,
            AuditCategory::ContractBroker,
            "test.audit",
            None,
            AuditOutcome::Succeeded,
            None,
            json!({}),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn maintenance_reuses_verified_tip_and_visits_due_rows_beyond_first_page() {
    let (_, app) = spawn_server(true).await;
    record_audit(&app).await;
    let (a, b) = tokio::join!(
        app.audit.verify_and_checkpoint(true),
        app.audit.verify_and_checkpoint(true)
    );
    let checkpoint = a.unwrap().1.unwrap();
    assert_eq!(b.unwrap().1.unwrap(), checkpoint);
    app.platform.run_maintenance_cycle().await.unwrap();

    let now = app.deps.clock.now();
    let mut due_id = String::new();
    for i in 0..=200 {
        let due = i == 200;
        let created_at = now - chrono::Duration::minutes(if due { 1 } else { 2 });
        let input = AgentInputRecord {
            id: PublicId::new(IdKind::AgentInput),
            org_id: PublicId::new(IdKind::Organization),
            project_id: PublicId::new(IdKind::Project),
            agent_id: PublicId::new(IdKind::Agent),
            state: AgentInputState::Scheduled,
            content_blocks: vec![],
            input_kind: AgentInputKind::Content,
            delivery_mode: AgentInputDeliveryMode::Queued,
            initial_taint: TaintLevel::Trusted,
            actor_id: None,
            idempotency_key: None,
            scheduled_for: Some(if due {
                now
            } else {
                now + chrono::Duration::days(1)
            }),
            backlog_order: 1,
            created_at,
        };
        if due {
            due_id = input.id.encode();
        }
        app.deps
            .resources
            .upsert(StoredResource {
                id: input.id.encode(),
                org_id: Some(input.org_id.encode()),
                project_id: Some(input.project_id.encode()),
                parent_id: Some(input.agent_id.encode()),
                kind: KIND_AGENT_INPUT.to_owned(),
                name: None,
                state: Some("scheduled".to_owned()),
                payload: serde_json::to_value(&input).unwrap(),
                created_at,
                updated_at: created_at,
                deleted_at: None,
            })
            .await
            .unwrap();
    }
    app.platform.run_maintenance_cycle().await.unwrap();
    let orphan = app
        .deps
        .resources
        .get(KIND_AGENT_INPUT, &due_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orphan.state.as_deref(), Some("canceled"));
    assert_eq!(orphan.payload["state"], "canceled");
    assert_eq!(
        app.deps
            .audit_log
            .latest_checkpoint()
            .await
            .unwrap()
            .unwrap(),
        checkpoint
    );
}

#[tokio::test]
async fn unchanged_audit_tip_still_checks_the_stored_signature() {
    let (_, app) = spawn_server(true).await;
    record_audit(&app).await;
    let verified = app.audit.verify_and_checkpoint(false).await.unwrap().0;
    app.deps
        .audit_log
        .save_checkpoint(AuditCheckpoint {
            sequence: verified.tip_sequence,
            tip_hash: verified.tip_hash,
            signed_at: app.deps.clock.now(),
            signer_key_id: "fixture".into(),
            hybrid_signature_b64: "invalid".into(),
        })
        .await
        .unwrap();
    let (check, _) = app.audit.verify_and_checkpoint(true).await.unwrap();
    assert!(!check.valid);
    assert!(
        check
            .failure_reason
            .unwrap()
            .contains("signature verification failed")
    );
}

fn stream_event(
    app: &Application,
    oid: PublicId,
    pid: PublicId,
    root: PublicId,
    aid: PublicId,
    sequence: i64,
) -> AgentEvent {
    AgentEvent {
        id: PublicId::new(IdKind::AgentEvent),
        org_id: oid,
        project_id: pid,
        agent_id: aid,
        agent_profile_id: None,
        parent_agent_id: (aid != root).then_some(root),
        root_agent_id: root,
        turn_id: PublicId::new(IdKind::AgentTurn),
        turn_sequence: 1,
        is_opening_event: true,
        sequence,
        event_kind: AgentEventKind::AgentInput,
        created_at: app.deps.clock.now(),
        payload: AgentEventPayload::AgentInput {
            agent_input_id: PublicId::new(IdKind::AgentInput),
            input_kind: AgentInputKind::Content,
            actor_id: None,
            input_idempotency_key: None,
            control_type: None,
            interaction_id: None,
            agent_config_id: None,
            content_blocks: vec![ContentBlock::Text {
                text: "stream test".into(),
                metadata: None,
            }],
        },
    }
}
async fn root_channel(f: &Fixture, header: Option<&str>) -> axum::body::BodyDataStream {
    use axum::extract::{Path as AxumPath, Query, State};
    use cobordum_http::{
        auth_extract::AuthPrincipal,
        sse::{StreamEventsQuery, stream_agent_events},
    };
    let mut headers = axum::http::HeaderMap::new();
    if let Some(h) = header {
        headers.insert("last-event-id", h.parse().unwrap());
    }
    let (ctx, _, credential) = f
        .app
        .auth_org
        .authenticate_bearer_scoped(&f.pat, "/api/v1/orgs")
        .await
        .unwrap();
    stream_agent_events(
        State(f.app.clone()),
        AuthPrincipal(ctx),
        axum::Extension(credential),
        AxumPath((f.org.encode(), f.project.encode(), f.root.encode())),
        headers,
        Query(StreamEventsQuery {
            after_sequence: Some(0),
            stream_deltas: None,
        }),
        None,
    )
    .await
    .unwrap()
    .into_body()
    .into_data_stream()
}
async fn read_frame(stream: &mut axum::body::BodyDataStream) -> String {
    let bytes = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn read_durable(stream: &mut axum::body::BodyDataStream) -> (i64, PublicId, i64) {
    let text = read_frame(stream).await;
    let id = text
        .lines()
        .find_map(|line| line.strip_prefix("id:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let event: AgentEvent = serde_json::from_str(
        text.lines()
            .find_map(|line| line.strip_prefix("data:"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    (id, event.agent_id, event.sequence)
}

#[tokio::test]
async fn root_reconnect_uses_tree_order_even_with_a_stale_query_cursor() {
    let f = Fixture::new().await;
    let child = PublicId::new(IdKind::Agent);
    let mut stream = root_channel(&f, None).await;
    for (pos, owner, seq) in [(1, f.root, 1), (2, child, 1), (3, child, 2), (4, child, 3)] {
        let event = stream_event(&f.app, f.org, f.project, f.root, owner, seq);
        f.app.deps.events.append_event(&event).await.unwrap();
        f.app
            .deps
            .event_bus
            .publish_agent_stream(f.root, SseStreamEvent::AgentEvent(event))
            .await
            .unwrap();
        assert_eq!(read_durable(&mut stream).await, (pos, owner, seq));
    }
    drop(stream);
    for (owner, seq) in [(f.root, 2), (f.root, 3), (child, 4), (f.root, 4)] {
        let event = stream_event(&f.app, f.org, f.project, f.root, owner, seq);
        f.app.deps.events.append_event(&event).await.unwrap();
    }
    let mut resumed = root_channel(&f, Some("4")).await;
    for expected in [
        (5, f.root, 2),
        (6, f.root, 3),
        (7, child, 4),
        (8, f.root, 4),
    ] {
        assert_eq!(read_durable(&mut resumed).await, expected);
    }
}

#[tokio::test]
async fn open_streams_end_after_access_is_withdrawn_but_survive_a_database_error() {
    use cobordum_domain::rbac::{OrgRole, ProjectRole};
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", dir.path().join("streams.db").display());
    let store = Arc::new(UnifiedSqlStore::connect(&url).await.unwrap());
    let f = Fixture::at(spawn_server_with_store(true, store).await).await;
    let auth = &f.app.auth_org;
    let (reader, reader_pat, _, _, _) = setup_user_org_project(&f.app, "reader@example.org").await;
    let reader_ctx = auth
        .build_auth_context(PrincipalKind::User, reader, true)
        .await
        .unwrap();
    let invitation = auth
        .create_invitation(&f.ctx, f.org, "reader@example.org", OrgRole::Member)
        .await
        .unwrap();
    auth.respond_invitation(&reader_ctx, invitation.id, true)
        .await
        .unwrap();
    auth.set_project_role(&f.ctx, f.org, f.project, reader, ProjectRole::Viewer)
        .await
        .unwrap();
    let (org_key, org_key_token) = auth
        .create_org_api_key(&f.ctx, f.org, "stream", OrgRole::Admin)
        .await
        .unwrap();
    let (pat, pat_token) = auth.create_pat(&f.ctx, "stream").await.unwrap();

    let open = async |token: &str| {
        f.client
            .get(f.url.replace("/inputs", "/events/stream"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
    };
    let mut kept = open(&f.pat).await;
    let mut withdrawn = Vec::new();
    for token in [&reader_pat, &org_key_token, &pat_token] {
        withdrawn.push(open(token).await);
    }

    // The first check fails in the database, which says nothing about access.
    let db = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("ALTER TABLE resources RENAME TO unavailable")
        .execute(&db)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(11_000)).await;
    sqlx::query("ALTER TABLE unavailable RENAME TO resources")
        .execute(&db)
        .await
        .unwrap();
    let publish = async |sequence| {
        let event = stream_event(&f.app, f.org, f.project, f.root, f.root, sequence);
        f.app.deps.events.append_event(&event).await.unwrap();
        f.app
            .deps
            .event_bus
            .publish_agent_stream(f.root, SseStreamEvent::AgentEvent(event))
            .await
            .unwrap();
    };
    publish(1).await;
    read_until(&mut kept, "id: 1\n").await;
    for stream in &mut withdrawn {
        read_until(stream, "id: 1\n").await;
    }

    auth.remove_project_role(&f.ctx, f.org, f.project, reader)
        .await
        .unwrap();
    auth.revoke_org_api_key(&f.ctx, f.org, org_key.id)
        .await
        .unwrap();
    auth.revoke_pat(&f.ctx, pat.id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(11_000)).await;
    publish(2).await;
    read_until(&mut kept, "id: 2\n").await;
    for stream in &mut withdrawn {
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), stream.chunk())
            .await
            .expect("a withdrawn stream must close")
            .unwrap()
        {
            let frame = String::from_utf8_lossy(&frame);
            assert!(!frame.contains("data:"), "{frame}");
        }
    }
}

/// Skip the heartbeats and events before `text`.
async fn read_until(stream: &mut reqwest::Response, text: &str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut read = String::new();
        while !read.contains(text) {
            let chunk = stream.chunk().await.unwrap().expect("the stream closed");
            read.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn lagged_stream_recovers_multiple_pages_before_the_closing_error() {
    let f = Fixture::new().await;
    let mut stream = root_channel(&f, None).await;
    for sequence in 1..=513 {
        let event = stream_event(&f.app, f.org, f.project, f.root, f.root, sequence);
        f.app.deps.events.append_event(&event).await.unwrap();
        f.app
            .deps
            .event_bus
            .publish_agent_stream(f.root, SseStreamEvent::AgentEvent(event))
            .await
            .unwrap();
    }
    f.app
        .deps
        .event_bus
        .publish_agent_stream(
            f.root,
            SseStreamEvent::Error {
                code: "service_unavailable".into(),
                error: "fixture".into(),
            },
        )
        .await
        .unwrap();
    for expected in 1..=513 {
        assert_eq!(
            read_durable(&mut stream).await,
            (expected, f.root, expected)
        );
    }
    let error = read_frame(&mut stream).await;
    assert!(error.contains("service_unavailable") && !error.contains("id:"));
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn maintenance_reports_observations_and_retries_provider_cleanup() {
    use cobordum_app::auth_org_service::KIND_DAEMON_TOKEN;
    use cobordum_app::platform_service::KIND_MACHINE_POOL;
    use cobordum_domain::machine::{
        Machine, MachineKind, MachinePool, MachineStatus, SandboxProviderKind,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let (_, app) = spawn_server(true).await;
    let provider = MockServer::start().await;
    let org = PublicId::new(IdKind::Organization);
    let pool_id = PublicId::new(IdKind::MachinePool);
    let machine_id = PublicId::new(IdKind::Machine);
    let token_id = PublicId::new(IdKind::MachineDaemonToken);
    let old = app.deps.clock.now() - chrono::Duration::days(2);
    let pool = MachinePool {
        id: pool_id,
        org_id: org,
        name: "fixture".into(),
        provider: SandboxProviderKind::E2b,
        provider_config: json!({"api_base_url":provider.uri()}),
        provider_auth_secret_id: None,
        settings: Default::default(),
        created_at: old,
        updated_at: old,
    };
    let machine = Machine {
        id: machine_id,
        org_id: org,
        name: "fixture".into(),
        kind: MachineKind::Pool,
        defaults: Default::default(),
        lifecycle: Default::default(),
        allocation: None,
        last_observed_at: None,
        owner_agent_id: None,
        machine_pool_id: Some(pool_id),
        status: MachineStatus::Offline,
        provider_resource_id: Some("test-runtime".into()),
        sandbox_url: None,
        observed_platform: None,
        created_at: old,
        updated_at: old,
    };
    let resources = &app.deps.resources;
    for (kind, id, parent, state, payload) in [
        (KIND_MACHINE_POOL, pool_id, org, "active", json!(pool)),
        (KIND_MACHINE, machine_id, pool_id, "offline", json!(machine)),
        (KIND_DAEMON_TOKEN, token_id, machine_id, "active", json!({})),
    ] {
        resources
            .upsert(StoredResource {
                kind: kind.to_owned(),
                id: id.encode(),
                parent_id: Some(parent.encode()),
                org_id: Some(org.encode()),
                project_id: None,
                name: None,
                state: Some(state.to_owned()),
                payload,
                created_at: old,
                updated_at: old,
                deleted_at: None,
            })
            .await
            .unwrap();
    }

    let deletion = |status| {
        Mock::given(method("DELETE"))
            .and(path("/sandboxes/test-runtime"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
    };
    deletion(503).mount(&provider).await;
    let report = app.platform.run_maintenance_cycle().await.unwrap();
    provider.verify().await;
    assert_eq!(report["jobs_registered"], 30);
    assert_eq!(report["jobs_executed"], 24);
    assert_eq!(
        report["jobs_observed_only"],
        json!([
            "update_assistants",
            "discover_provider_runtimes",
            "merge_hourly_model_costs",
            "reconcile_github_checks",
            "provision_default_model_provider",
            "refresh_model_prices",
        ])
    );
    assert_eq!(report["jobs"]["delete_idle_pool_machines"], 0);
    let retry = resources
        .get(KIND_MACHINE, &machine_id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retry.state.as_deref(), Some("deleting"));
    assert_eq!(retry.payload["provider_resource_id"], "test-runtime");
    assert!(
        resources
            .get(KIND_DAEMON_TOKEN, &token_id.encode())
            .await
            .unwrap()
            .is_none()
    );

    // A prior delete may have succeeded despite a lost acknowledgement.
    provider.reset().await;
    deletion(404).mount(&provider).await;
    let report = app.platform.run_maintenance_cycle().await.unwrap();
    provider.verify().await;
    assert_eq!(report["jobs"]["cleanup_pool_machines"], 1);
    assert!(
        resources
            .get(KIND_MACHINE, &machine_id.encode())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        resources
            .get(KIND_DAEMON_TOKEN, &token_id.encode())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn cron_retries_the_same_occurrence_after_the_backlog_drains() {
    use cobordum_app::platform_service::KIND_CRON_TRIGGER;
    use cobordum_domain::cron::{CronTriggerTarget, cron_idempotency_key};
    use cobordum_domain::execution::MAX_PENDING_AGENT_CONTENT_INPUTS;

    let f = Fixture::new().await;
    f.hold_turn().await;
    let resources = &f.app.deps.resources;
    let mut trigger = f
        .app
        .platform
        .create_cron_trigger(
            &f.ctx,
            f.org,
            f.project,
            "fixture",
            "* * * * *",
            "UTC",
            "scheduled message",
            CronTriggerTarget::Agent {
                agent_id: f.root,
                delivery_mode: "queued".into(),
            },
        )
        .await
        .unwrap();
    let now = f.app.deps.clock.now();
    let due = now - chrono::Duration::minutes(1);
    trigger.next_fire_at = Some(due);
    let id = trigger.id.encode();
    let mut row = resources
        .get(KIND_CRON_TRIGGER, &id)
        .await
        .unwrap()
        .unwrap();
    row.payload = json!(trigger);
    resources.upsert(row).await.unwrap();
    let mut oldest = String::new();
    for order in 1..=MAX_PENDING_AGENT_CONTENT_INPUTS {
        let id = PublicId::new(IdKind::AgentInput).encode();
        if order == 1 {
            oldest = id.clone();
        }
        resources.upsert(StoredResource {
            kind:KIND_AGENT_INPUT.into(),id,org_id:Some(f.org.encode()),
            project_id:Some(f.project.encode()),parent_id:Some(f.root.encode()),
            state:Some("received".into()),name:None,
            payload:json!({"state":"received","input_kind":"content","delivery_mode":"queued","backlog_order":order}),
            created_at:now,updated_at:now,deleted_at:None,
        }).await.unwrap();
    }
    let report = f.app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(report["fired_cron_triggers"], 0);
    let pending = resources
        .get(KIND_CRON_TRIGGER, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        pending.payload["failure_report"]["code"],
        "AgentBacklogFull"
    );
    assert_eq!(pending.payload["next_fire_at"], json!(due));
    assert!(pending.payload["last_fired_at"].is_null());

    resources
        .transition_state(KIND_AGENT_INPUT, &oldest, "received", "canceled", now)
        .await
        .unwrap();
    let retry = f.app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(retry["fired_cron_triggers"], 1);
    let completed = resources
        .get(KIND_CRON_TRIGGER, &id)
        .await
        .unwrap()
        .unwrap();
    assert!(completed.payload["failure_report"].is_null());
    assert!(completed.payload["last_fired_at"].is_string());
    let saved = resources
        .find_by_name(
            KIND_AGENT_INPUT,
            Some(&f.org.encode()),
            Some(&f.project.encode()),
            &cron_idempotency_key(trigger.id, due),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.payload["scheduled_for"], json!(due));
    assert_eq!(
        saved.payload["backlog_order"],
        MAX_PENDING_AGENT_CONTENT_INPUTS + 1
    );
}

#[tokio::test]
async fn verification_carries_a_signed_anchor_across_a_page_boundary() {
    let (_, app) = spawn_server(true).await;
    record_audit(&app).await;
    let (_, anchor) = app.audit.verify_and_checkpoint(true).await.unwrap();
    assert_eq!(anchor.unwrap().sequence, 1);
    for _ in 0..1000 {
        record_audit(&app).await;
    }
    let (check, later) = app.audit.verify_and_checkpoint(true).await.unwrap();
    assert!(check.valid);
    assert_eq!(check.entries_checked, 1001);
    let checkpoint = later.unwrap();
    assert_eq!(checkpoint.sequence, 1001);
    let (unchanged, reused) = app.audit.verify_and_checkpoint(true).await.unwrap();
    assert_eq!(unchanged, check);
    assert_eq!(reused.unwrap(), checkpoint);
}

/// The real chain, with a clock and optionally one rewritten stored entry.
struct AuditedStore {
    inner: Arc<UnifiedSqlStore>,
    now: std::sync::Mutex<DateTime<Utc>>,
    rewritten: AtomicU64,
    entries_read: AtomicU64,
}

impl cobordum_ports::clock::ClockPort for AuditedStore {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap()
    }
}

#[async_trait::async_trait]
impl AuditLogPort for AuditedStore {
    async fn append(&self, input: AuditRecordInput) -> DomainResult<AuditEntry> {
        self.inner.append(input).await
    }
    async fn audit_tip(&self) -> DomainResult<(u64, String)> {
        self.inner.audit_tip().await
    }
    async fn list(
        &self,
        org: Option<PublicId>,
        after: u64,
        limit: usize,
    ) -> DomainResult<Vec<AuditEntry>> {
        let mut page = AuditLogPort::list(&*self.inner, org, after, limit).await?;
        self.entries_read
            .fetch_add(page.len() as u64, Ordering::SeqCst);
        for entry in &mut page {
            if entry.sequence == self.rewritten.load(Ordering::SeqCst) {
                entry.action = "rewritten".into();
            }
        }
        Ok(page)
    }
    async fn save_checkpoint(&self, cp: AuditCheckpoint) -> DomainResult<()> {
        self.inner.save_checkpoint(cp).await
    }
    async fn latest_checkpoint(&self) -> DomainResult<Option<AuditCheckpoint>> {
        self.inner.latest_checkpoint().await
    }
    async fn checkpoint_at(&self, sequence: u64) -> DomainResult<Option<AuditCheckpoint>> {
        self.inner.checkpoint_at(sequence).await
    }
}

async fn audited_app() -> (Arc<AuditedStore>, Application) {
    let inner = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let audited = Arc::new(AuditedStore {
        inner: inner.clone(),
        now: std::sync::Mutex::new(Utc::now()),
        rewritten: AtomicU64::new(0),
        entries_read: AtomicU64::new(0),
    });
    let (_, app) = spawn_server_with(true, inner, |deps| {
        deps.clock = audited.clone();
        deps.audit_log = audited.clone();
    })
    .await;
    (audited, app)
}

#[tokio::test]
async fn incremental_verification_reads_only_the_checkpoint_and_newer_entries() {
    let (store, app) = audited_app().await;
    for _ in 0..1001 {
        record_audit(&app).await;
    }
    // Without a signed anchor there is nothing to start from.
    let (first, _) = app.audit.verify_since_checkpoint().await.unwrap();
    assert_eq!((first.valid, first.entries_checked), (true, 1001));
    for _ in 0..2 {
        record_audit(&app).await;
    }
    store.entries_read.store(0, Ordering::SeqCst);
    let (check, signed) = app.audit.verify_since_checkpoint().await.unwrap();
    assert!(check.valid);
    assert_eq!((check.entries_checked, check.tip_sequence), (2, 1003));
    assert_eq!(store.entries_read.load(Ordering::SeqCst), 3);
    let signed = signed.unwrap();
    assert_eq!((signed.sequence, &signed.tip_hash), (1003, &check.tip_hash));
    record_audit(&app).await;

    for (rewritten, incremental) in [(1003, false), (1004, false), (500, true)] {
        store.rewritten.store(rewritten, Ordering::SeqCst);
        let (partial, _) = app.audit.verify_since_checkpoint().await.unwrap();
        assert_eq!(partial.valid, incremental, "{rewritten}");
        assert_eq!(partial.failure_reason.is_none(), incremental);
        let (full, _) = app.audit.verify_and_checkpoint(false).await.unwrap();
        assert!(!full.valid, "{rewritten}");
    }
}

#[tokio::test]
async fn maintenance_alternates_incremental_and_full_audit_verification() {
    let (store, app) = audited_app().await;
    for _ in 0..5 {
        record_audit(&app).await;
    }
    let start = Utc::now();
    // (minutes since start, rewritten entry, scope, valid)
    for (minutes, rewritten, scope, valid) in [
        (0, 0, "full", true),
        (1, 0, "since_checkpoint", true),
        // An older rewrite waits for the next full pass, as documented.
        (59, 2, "since_checkpoint", true),
        (60, 2, "full", false),
        // Never fall back to the partial check after a failure.
        (61, 2, "full", false),
        (62, 0, "full", true),
        (63, 5, "since_checkpoint", false),
        (64, 0, "full", true),
        (65, 0, "since_checkpoint", true),
    ] {
        *store.now.lock().unwrap() = start + chrono::Duration::minutes(minutes);
        store.rewritten.store(rewritten, Ordering::SeqCst);
        store.entries_read.store(0, Ordering::SeqCst);
        let report = app.platform.run_maintenance_cycle().await.unwrap();
        assert_eq!(report["audit_verification_scope"], scope, "{minutes}");
        assert_eq!(report["audit_chain_valid"], valid, "{minutes}");
        assert_eq!(report["audit_fully_verified_at"].is_null(), !valid);
        if scope == "since_checkpoint" {
            assert_eq!(store.entries_read.load(Ordering::SeqCst), 1);
            assert_eq!(report["audit_entries_checked"], 0);
        }
    }
    let metrics = app.deps.metrics.render_prometheus();
    assert!(metrics.contains("cobordum_audit_verification_failures_total 3\n"));
}

#[tokio::test]
async fn due_inputs_are_released_before_a_failing_audit_pass() {
    struct Unreadable(Arc<UnifiedSqlStore>);
    #[async_trait::async_trait]
    impl AuditLogPort for Unreadable {
        async fn append(&self, input: AuditRecordInput) -> DomainResult<AuditEntry> {
            self.0.append(input).await
        }
        async fn audit_tip(&self) -> DomainResult<(u64, String)> {
            Err(cobordum_domain::error::DomainError::internal("unavailable"))
        }
        async fn list(
            &self,
            _: Option<PublicId>,
            _: u64,
            _: usize,
        ) -> DomainResult<Vec<AuditEntry>> {
            unreachable!("the tip is read first")
        }
        async fn save_checkpoint(&self, _: AuditCheckpoint) -> DomainResult<()> {
            unreachable!("nothing was verified")
        }
        async fn latest_checkpoint(&self) -> DomainResult<Option<AuditCheckpoint>> {
            Ok(None)
        }
        async fn checkpoint_at(&self, _: u64) -> DomainResult<Option<AuditCheckpoint>> {
            Ok(None)
        }
    }
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let (addr, app) = spawn_server_with(true, store.clone(), |deps| {
        deps.audit_log = Arc::new(Unreadable(store));
    })
    .await;
    let f = Fixture::at((addr, app)).await;
    f.hold_turn().await;
    let due = Utc::now() + chrono::Duration::milliseconds(300);
    let input = f.create("soon", Some(due), 201).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(f.app.platform.run_maintenance_cycle().await.is_err());
    let id = input["id"].as_str().unwrap();
    let row = f.app.deps.resources.get("agent_input", id).await.unwrap();
    assert_eq!(row.unwrap().state.as_deref(), Some("received"));
}

#[tokio::test]
async fn input_rejects_duplicate_replay_headers_before_admission() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    let response = f
        .client
        .post(&f.url)
        .bearer_auth(&f.pat)
        .header("Idempotency-Key", "first")
        .header("Idempotency-Key", "other")
        .json(&json!({"message":"first"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    f.create("first", None, 201).await;
}

#[tokio::test]
async fn input_cleanup_never_reopens_a_consumed_key() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    let store = &*f.app.deps.resources;
    for state in ["resolved", "consumed", "canceled"] {
        let value = f.create(state, None, 201).await;
        let id = value["id"].as_str().unwrap();
        let mut row = store.get("agent_input", id).await.unwrap().unwrap();
        row.state = Some(state.into());
        row.payload["state"] = state.into();
        row.updated_at -= chrono::Duration::days(8);
        row.created_at = row.updated_at;
        store.upsert(row).await.unwrap();
        let report = f.app.platform.run_maintenance_cycle().await.unwrap();
        assert_eq!(report["cleaned_inbox_records"], 1);
        assert!(store.get("agent_input", id).await.unwrap().is_none());
        f.create(state, None, 409).await;
        assert_eq!(
            store
                .count_live("agent_input", Some("received"))
                .await
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn actor_and_input_share_one_admission_and_replay_cannot_mutate_an_actor() {
    use cobordum_app::auth_org_service::KIND_ACTOR;
    use cobordum_domain::rbac::OrgRole;
    let f = Fixture::new().await;
    f.hold_turn().await;
    let (api_key, key) = f
        .app
        .auth_org
        .create_org_api_key(&f.ctx, f.org, "actor-test", OrgRole::Admin)
        .await
        .unwrap();
    let send = |token: &str, idem: &str, user: &str, name: &str| {
        let req=f.client.post(&f.url).bearer_auth(token).header("Idempotency-Key",idem)
            .json(&json!({"message":"text","actor":{"provider_user_id":user,"provider_tenant_id":"example","display_name":name}}));
        async move {
            let resp = req.send().await.unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap();
            (status, body)
        }
    };
    assert_eq!(send(&f.pat, "u", "fake", "User").await.0, 400);
    let first = f.create("normal-user", None, 201).await;
    let second = f.create("normal-user2", None, 201).await;
    assert_eq!(first["actor_id"], second["actor_id"]);
    assert!(first["actor_id"].as_str().unwrap().starts_with("actr_"));
    let key_input = f
        .client
        .post(&f.url)
        .bearer_auth(&key)
        .header("Idempotency-Key", "key")
        .json(&json!({"message":"text"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let key_actor = &key_input["agent_input"]["actor_id"];
    assert!(key_actor.as_str().unwrap().starts_with("actr_"));
    assert_ne!(key_actor, &first["actor_id"]);
    assert_eq!(send(&key, "key", "changed", "X").await.0, 409);
    let (a, b) = tokio::join!(
        send(&key, "once", "x", "Old"),
        send(&key, "once", "x", "Old")
    );
    assert!(matches!((a.0, b.0), (201, 200) | (200, 201)), "{a:?} {b:?}");
    assert_eq!(a.1["agent_input"], b.1["agent_input"]);
    let input = &a.1["agent_input"];
    assert_eq!(input["initial_taint"], "untrusted");
    let (status, updated) = send(&key, "twice", "x", "New").await;
    assert_eq!(status, 201);
    assert_eq!(input["actor_id"], updated["agent_input"]["actor_id"]);
    assert_eq!(send(&key, "once", "x", "Old").await.0, 200);
    assert_eq!(
        send(&key, "once", "never-committed", "Spurious").await.0,
        409
    );
    let actors = f
        .app
        .deps
        .resources
        .list(
            KIND_ACTOR,
            Some(&f.org.encode()),
            Some(&f.project.encode()),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        actors
            .iter()
            .filter(|r| r.payload["kind"] == "external")
            .count(),
        1
    );
    let actor = actors
        .iter()
        .find(|r| r.payload["kind"] == "external")
        .unwrap();
    assert_eq!(actor.id, input["actor_id"]);
    assert_eq!(actor.payload["display_name"], "New");
    assert_eq!(actor.payload["external_id"], "x");
    let user = actors.iter().find(|r| r.id == first["actor_id"]).unwrap();
    assert_eq!(user.payload["kind"], "cobordum");
    assert_eq!(user.payload["external_id"], f.ctx.principal_id.encode());
    let auth_key = actors.iter().find(|r| r.id == *key_actor).unwrap();
    assert_eq!(auth_key.payload["kind"], "cobordum");
    assert_eq!(auth_key.payload["external_id"], api_key.id.encode());
}

#[path = "cron_contracts.rs"]
mod cron_contracts;

#[tokio::test]
async fn on_demand_audit_verification_is_limited_per_organization() {
    let f = Fixture::new().await;
    let base = f.url.split("/projects/").next().unwrap();
    let verify = || {
        f.client
            .post(format!("{base}/audit-logs/verify"))
            .bearer_auth(&f.pat)
            .send()
    };
    for _ in 0..6 {
        assert_eq!(verify().await.unwrap().status(), 200);
    }
    let limited = verify().await.unwrap();
    assert_eq!(limited.status(), 429);
    assert!(limited.headers().contains_key("retry-after"));
    // Scheduled maintenance does not share the limit.
    let (report, _) = f.app.audit.verify_and_checkpoint(true).await.unwrap();
    assert!(report.valid);
}

#[tokio::test]
async fn backlog_selects_only_waiting_inputs_and_validates_the_agent_id() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    f.create("waiting", None, 201).await;
    let done = f.create("done", None, 201).await;
    let resources = &f.app.deps.resources;
    let id = done["id"].as_str().unwrap();
    let mut row = resources.get(KIND_AGENT_INPUT, id).await.unwrap().unwrap();
    row.state = Some("resolved".into());
    row.payload = json!({"input_kind":"content"});
    resources.upsert(row).await.unwrap();
    assert_eq!(f.backlog().await, ["waiting"]);

    let url = f.url.replace(&f.root.encode(), "agt_invalid");
    let invalid = f
        .client
        .get(format!("{url}/backlog"))
        .bearer_auth(&f.pat)
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 400);
}
