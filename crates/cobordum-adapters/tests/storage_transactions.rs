//! Exercise two independent connection pools against the same database.
//! Run the ignored case with COBORDUM_TEST_POSTGRES_URL pointing to a test
//! database where the role can create its own isolated schema.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{Duration, Utc};
use cobordum_adapters::storage_sql::UnifiedSqlStore;
use cobordum_domain::audit::AuditCheckpoint;
use cobordum_domain::error::ErrorCode;
use cobordum_domain::events::{AgentEvent, AgentEventKind, AgentEventPayload};
use cobordum_domain::execution::AgentInputKind;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_ports::storage::{
    AgentEventStorePort, AuditLogPort, ResourceFilter, ResourceStorePort, RuntimeLeaseStatus,
    StoredResource,
};
use serde_json::json;
use uuid::Uuid;

#[path = "storage_transactions/budgets.rs"]
mod budgets;
#[path = "storage_transactions/legacy_payload.rs"]
mod legacy_payload;
#[path = "storage_transactions/lookups.rs"]
mod lookups;
#[path = "storage_transactions/memory.rs"]
mod memory;
#[path = "storage_transactions/retention.rs"]
mod retention;
#[path = "storage_transactions/timeline.rs"]
mod timeline;

type Store = UnifiedSqlStore;

#[tokio::test]
async fn sqlite_transactions_across_independent_pools() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", dir.path().join("two-pools.db").display());
    storage_contracts(&url).await;
}

#[tokio::test]
#[ignore = "requires COBORDUM_TEST_POSTGRES_URL"]
async fn postgres_transactions_across_independent_pools() {
    let mut url = url::Url::parse(&std::env::var("COBORDUM_TEST_POSTGRES_URL").unwrap()).unwrap();
    let admin = sqlx::PgPool::connect(url.as_str()).await.unwrap();
    // Identifier consists entirely of a fixed prefix and generated hex.
    let schema = format!("storage_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    url.query_pairs_mut()
        .append_pair("options[search_path]", &schema);
    legacy_payload::upgrade(url.as_str()).await;
    storage_contracts(url.as_str()).await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

fn row(kind: &str, id: &str, state: &str) -> StoredResource {
    let now = Utc::now();
    StoredResource {
        id: id.into(),
        kind: kind.into(),
        org_id: Some("org".into()),
        project_id: Some("project".into()),
        parent_id: Some("owner".into()),
        state: Some(state.into()),
        name: None,
        payload: json!({"state":state}),
        created_at: now,
        updated_at: now,
        deleted_at: None,
    }
}

fn input(id: &str, key: &str, state: &str) -> StoredResource {
    let mut rec = row("agent_input", id, state);
    rec.name = Some(key.into());
    rec.payload["input_kind"] = "content".into();
    rec
}

async fn insert_legacy(a: &Store, url: &str, legacy: &AgentEvent) {
    const INSERT: &str = "INSERT INTO agent_events
        (agent_id, sequence, turn_id, event_kind, payload, created_at)
        VALUES ($1, $2, $3, 'agent_input', $4, $5)";
    let payload = serde_json::to_string(legacy).unwrap();
    let created_at = legacy
        .created_at
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    if let Some(pg) = a.pg_pool() {
        sqlx::query(INSERT)
            .bind(legacy.agent_id.encode())
            .bind(legacy.sequence)
            .bind(legacy.turn_id.encode())
            .bind(&payload)
            .bind(&created_at)
            .execute(pg)
            .await
            .unwrap();
    } else {
        let sqlite = sqlx::SqlitePool::connect(url).await.unwrap();
        sqlx::query(INSERT)
            .bind(legacy.agent_id.encode())
            .bind(legacy.sequence)
            .bind(legacy.turn_id.encode())
            .bind(&payload)
            .bind(&created_at)
            .execute(&sqlite)
            .await
            .unwrap();
        sqlite.close().await;
    }
}

async fn storage_contracts(url: &str) {
    let a = Store::connect(url).await.unwrap();
    let root = PublicId::new(IdKind::Agent);
    let mut legacy = event(root, root);
    legacy.sequence = 1;
    // Both the NUL and the literal escape are valid JSON string contents.
    // Neither may obstruct an upgrade or change during metadata projection.
    if let AgentEventPayload::AgentInput { content_blocks, .. } = &mut legacy.payload {
        content_blocks.push(cobordum_domain::events::ContentBlock::Text {
            text: "nul:\0 literal:\\u0000".into(),
            metadata: Some(json!({"data":["a\0b","a\\u0000b"]})),
        });
    }
    insert_legacy(&a, url, &legacy).await;
    let b = Store::connect(url).await.unwrap();
    a.migrate().await.unwrap();
    let turns = b
        .page_turns(
            root,
            cobordum_domain::events::TurnWindow::new(None, Some(1)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(turns.data[0].opening_events, [legacy.clone()]);
    assert_eq!(
        b.list_tree_events(root, 0, 10).await.unwrap(),
        vec![(1, legacy)]
    );
    event_ordering(&a, &b, root).await;
    timeline::run(&a, &b).await;
    timeline::limits(&a, &b).await;
    runtime_leases(&a, &b, root).await;
    maintenance_counts(&a, &b).await;
    a.upsert(row("agent", "owner", "active")).await.unwrap();
    queue_admission(&a, &b).await;
    cancellable_schedules(&a, &b).await;
    interaction_claims(&a, &b).await;
    exact_snapshot_cas(&a, &b).await;
    cron_and_prepared_claims(&a, &b).await;
    if a.pg_pool().is_some() {
        postgres_listener_lifecycle(&a, &b).await;
    }
    atomic_backlog_edits(&a, &b).await;
    catalog_edits(&a, &b).await;
    owned_prompt_visibility(&a, &b).await;
    factory_claims(&a, &b, false).await;
    factory_claims(&a, &b, true).await;
    factory_listing(&a, &b).await;
    checkpoint_immutability(&a, &b).await;
    memory::memory_transactions(&a, &b).await;
    budgets::legacy_budget_scope(&a).await;
    peer_message_quota(&a, &b).await;
    invalid_stored_times(&a, &b, url).await;
    pending_archive_work(&a, &b).await;
    pending_inputs(&a, &b).await;
    retained_inputs(&a, &b).await;
    continuation_controls(&a, &b).await;
    lookups::scoped_lists(&a, &b).await;
    lookups::usage_window(&a, &b).await;
    lookups::actor_identities(&a, &b).await;
    lookups::latest_checkpoint(&a, &b).await;
    lookups::unstorable_text(&a).await;
    retention::execution_handoffs(&a, &b).await;
    retention::process_reports(&a, &b).await;
    named_rows(&a, &b).await;
    timeline::migration(&a, &b, url).await;
}

async fn named_rows(a: &Store, b: &Store) {
    for (id, org, name, state) in [
        ("n3", "org", "ana@example.org", "pending"),
        ("n1", "other", "ana@example.org", "pending"),
        ("n2", "org", "ANA@example.org", "pending"),
        ("n4", "org", "ana@example.org", "accepted"),
        ("n5", "org", "ana@example.org", "pending"),
    ] {
        let mut item = row("named", id, state);
        item.org_id = Some(org.into());
        item.name = Some(name.into());
        a.upsert(item).await.unwrap();
    }
    assert!(a.soft_delete("named", "n5").await.unwrap());
    let found = b
        .list_by_name("named", "ana@example.org", "pending")
        .await
        .unwrap();
    let ids: Vec<_> = found.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["n3", "n1"]);
}

async fn pending_archive_work(a: &Store, b: &Store) {
    let agent = PublicId::new(IdKind::Agent);
    let id = agent.encode();
    a.upsert(row("agent", &id, "active")).await.unwrap();
    let now = Utc::now();
    for (kind, state, pending) in [
        ("agent_input", "received", true),
        ("agent_input", "scheduled", true),
        ("agent_input", "resolved", false),
        ("agent_input", "canceled", false),
        ("agent_interaction", "open", true),
        ("agent_interaction", "resolved", false),
        ("tool_call", "ready", true),
        ("tool_call", "completed", false),
        ("process", "queued", true),
        ("process", "starting", true),
        ("process", "running", true),
        ("process", "exited", false),
    ] {
        let mut item = row(kind, "pending-item", state);
        item.parent_id = Some(id.clone());
        a.upsert(item).await.unwrap();
        let mut tx = b.begin_resource_write().await.unwrap();
        tx.lock("agent", &id).await.unwrap().unwrap();
        assert_eq!(
            tx.has_pending_agent_work(agent, now).await.unwrap(),
            pending
        );
        tx.commit().await.unwrap();
        a.hard_delete(kind, "pending-item").await.unwrap();
    }
}

async fn invalid_stored_times(a: &Store, b: &Store, url: &str) {
    let resource = row("bad_time", "bad_time", "ready");
    a.upsert(resource.clone()).await.unwrap();
    // Test only the disposable schema, after the valid reads have finished.
    const TIMES: [&str; 2] = [
        "UPDATE resources SET updated_at='invalid' WHERE kind='bad_time'",
        "UPDATE audit_checkpoints SET signed_at='invalid' WHERE sequence=1",
    ];
    if let Some(pg) = a.pg_pool() {
        for sql in TIMES {
            sqlx::query(sql).execute(pg).await.unwrap();
        }
    } else {
        let pool = sqlx::SqlitePool::connect(url).await.unwrap();
        for sql in TIMES {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool.close().await;
    }
    assert!(b.get(&resource.kind, &resource.id).await.is_err());
    assert!(b.checkpoint_at(1).await.is_err());
}

async fn maintenance_counts(a: &Store, b: &Store) {
    let since = Utc::now() - Duration::hours(1);
    let kind = "model_usage_record";
    let mut tx = a.begin_resource_write().await.unwrap();
    for (id, offset, data) in [
        ("free", 0, json!({"effective_usd":"0"})),
        (
            "quoted",
            1,
            json!({"effective_usd":null, "provider_reported_usd":"0.02", "model":"a\0b\\u0000"}),
        ),
        ("missing", 2, json!({"effective_usd":null})),
        ("legacy", -1, json!({})),
    ] {
        let mut usage = row(
            kind,
            id,
            if id == "legacy" {
                "pending"
            } else {
                "committed"
            },
        );
        usage.payload = data;
        usage.created_at = since + Duration::nanoseconds(offset);
        tx.insert(&usage).await.unwrap();
    }
    tx.commit().await.unwrap();
    let mut removed = row(kind, "deleted", "committed");
    removed.deleted_at = Some(Utc::now());
    a.upsert(removed).await.unwrap();
    assert_eq!(b.count_live(kind, None).await.unwrap(), 4);
    assert_eq!(b.count_live(kind, Some("committed")).await.unwrap(), 3);
    assert_eq!(b.count_live(kind, Some("other")).await.unwrap(), 0);
    let counts = b.model_usage_counts(since).await.unwrap();
    assert_eq!((counts.recent, counts.unpriced), (3, 2));
}

// Distinguish an escaped JSON NUL, six ordinary characters, and a
// backslash immediately preceding a real NUL, even in nested payloads.
const JSON_TEXT: &str = "real\0literal\\u0000adjacent\\\0end";

async fn queue_admission(a: &Store, b: &Store) {
    let message = |id: &str| {
        let mut row = input(id, "retry", "received");
        row.payload["content_blocks"] = json!([{"type":"text","text":JSON_TEXT}]);
        row
    };
    let (left, right) = tokio::join!(
        a.enqueue_input_once(message("a"), 1),
        b.enqueue_input_once(message("b"), 1),
    );
    let id = left.unwrap().id;
    assert_eq!(right.unwrap().id, id);
    assert_eq!(
        a.list_by_state("agent_input", "received", 3)
            .await
            .unwrap()
            .len(),
        1
    );
    let full = a
        .enqueue_input_once(input("c", "another", "received"), 1)
        .await
        .unwrap_err();
    assert_eq!(full.code, ErrorCode::AgentBacklogFull);

    // Internal continuations and client keys occupy different namespaces.
    let mut continuation = input("resume", "retry", "received");
    continuation.payload["input_kind"] = "interaction_response".into();
    let resume = b
        .enqueue_input_once(continuation, usize::MAX)
        .await
        .unwrap();
    assert_eq!(resume.id, "resume");
    assert_eq!(resume.payload["backlog_order"], 2);
    let now = Utc::now();
    let (left, right) = tokio::join!(
        a.claim_input(&id, "owner", now),
        b.claim_input(&id, "owner", now),
    );
    assert_ne!(left.unwrap().is_some(), right.unwrap().is_some());
    let resolved = b.get("agent_input", &id).await.unwrap().unwrap();
    assert_eq!(resolved.state.as_deref(), Some("resolved"));
    assert_eq!(resolved.payload["state"], "resolved");
    assert_eq!(resolved.payload["content_blocks"][0]["text"], JSON_TEXT);

    let stale = a
        .enqueue_input_once(input("stale", "stale", "received"), 1)
        .await
        .unwrap();
    b.soft_delete("agent_input", &stale.id).await.unwrap();
    assert!(
        a.claim_input(&stale.id, "owner", now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!a.update_if_state(stale, "received").await.unwrap());
}

async fn cancellable_schedules(a: &Store, b: &Store) {
    let mut scheduled = input("due", "due", "scheduled");
    let due = Utc::now() + Duration::seconds(1);
    scheduled.payload["scheduled_for"] = json!(due);
    a.enqueue_input_once(scheduled, 1).await.unwrap();
    assert!(
        b.release_scheduled_input("due", "owner", Utc::now(), 1)
            .await
            .unwrap()
            .is_none()
    );
    let ordinary = a
        .enqueue_input_once(input("older", "older", "received"), 1)
        .await
        .unwrap();
    // Full content queue preserves the schedule until an admission slot opens.
    assert!(
        b.release_scheduled_input("due", "owner", due, 1)
            .await
            .unwrap()
            .is_none()
    );
    let (left, right) = tokio::join!(
        a.release_scheduled_input("due", "owner", due, 2),
        b.release_scheduled_input("due", "owner", due, 2),
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_ne!(left.is_some(), right.is_some());
    let promoted = left.or(right).unwrap();
    assert_eq!(promoted.payload["state"], "received");
    assert_eq!(
        promoted.payload["backlog_order"].as_i64().unwrap(),
        ordinary.payload["backlog_order"].as_i64().unwrap() + 1
    );
    assert!(
        !a.transition_state("agent_input", "due", "scheduled", "canceled", due)
            .await
            .unwrap()
    );
    assert!(
        b.transition_state("agent_input", "due", "received", "canceled", due)
            .await
            .unwrap()
    );
    assert!(a.claim_input("due", "owner", due).await.unwrap().is_none());
    assert_eq!(
        a.get("agent_input", "due").await.unwrap().unwrap().payload["state"],
        "canceled"
    );
}

async fn interaction_claims(a: &Store, b: &Store) {
    let mut interaction = row("agent_interaction", "permission", "open");
    interaction.payload["interaction_kind"] = "permission".into();
    interaction.payload["tool_call_id"] = "call".into();
    a.upsert(interaction.clone()).await.unwrap();
    let running = row("tool_call", "call", "running");
    let mut resolved = interaction.clone();
    resolved.state = Some("resolved".into());
    resolved.payload["state"] = "resolved".into();
    // Missing tool must roll back the interaction write.
    assert!(
        !a.resolve_and_claim_tool(resolved.clone(), Some(running.clone()), &mut [])
            .await
            .unwrap()
    );
    assert_eq!(
        b.get("agent_interaction", "permission")
            .await
            .unwrap()
            .unwrap()
            .payload["state"],
        "open"
    );
    a.upsert(row("tool_call", "call", "awaiting_permission"))
        .await
        .unwrap();
    let (left, right) = tokio::join!(
        a.resolve_and_claim_tool(resolved.clone(), Some(running.clone()), &mut []),
        b.resolve_and_claim_tool(resolved, Some(running), &mut []),
    );
    assert_ne!(left.unwrap(), right.unwrap());

    let gate = row("agent_interaction", "gate", "open");
    a.upsert(gate.clone()).await.unwrap();
    let mut cancel = gate.clone();
    cancel.state = Some("canceled".into());
    cancel.payload["state"] = "canceled".into();
    let steering = input("steer", "steer", "received");
    let mut stale_tool = b.get("tool_call", "call").await.unwrap().unwrap();
    // A changed payload must invalidate the snapshot even in the same state.
    stale_tool.payload["revision"] = 2.into();
    let mut complete = stale_tool.clone();
    complete.state = Some("completed".into());
    complete.payload["state"] = "completed".into();
    let stale = vec![(gate.clone(), cancel.clone()), (stale_tool, complete)];
    let err = a
        .enqueue_input_with_cancellations(steering.clone(), 20, stale, &mut [])
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::StateTransitionConflict);
    assert!(b.get("agent_input", "steer").await.unwrap().is_none());
    assert_eq!(
        b.get("agent_interaction", "gate")
            .await
            .unwrap()
            .unwrap()
            .payload["state"],
        "open"
    );
    a.enqueue_input_with_cancellations(steering, 20, vec![(gate, cancel)], &mut [])
        .await
        .unwrap();
    assert_eq!(
        b.get("agent_interaction", "gate")
            .await
            .unwrap()
            .unwrap()
            .payload["state"],
        "canceled"
    );
}

fn event(root: PublicId, owner: PublicId) -> AgentEvent {
    AgentEvent {
        id: PublicId::new(IdKind::AgentEvent),
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        agent_id: owner,
        agent_profile_id: None,
        parent_agent_id: (owner != root).then_some(root),
        root_agent_id: root,
        turn_id: PublicId::new(IdKind::AgentTurn),
        turn_sequence: 1,
        is_opening_event: true,
        sequence: 0,
        event_kind: AgentEventKind::AgentInput,
        created_at: Utc::now(),
        payload: AgentEventPayload::AgentInput {
            agent_input_id: PublicId::new(IdKind::AgentInput),
            input_kind: AgentInputKind::Content,
            actor_id: None,
            input_idempotency_key: None,
            control_type: None,
            interaction_id: None,
            agent_config_id: None,
            content_blocks: vec![],
        },
    }
}

async fn event_ordering(a: &Store, b: &Store, root: PublicId) {
    let child = PublicId::new(IdKind::Agent);
    let (mut first, mut second, mut third) =
        (event(root, root), event(root, root), event(root, child));
    let (left, right, other) = tokio::join!(
        a.append_sequenced_event(&mut first),
        b.append_sequenced_event(&mut second),
        a.append_sequenced_event(&mut third),
    );
    assert_eq!(left.unwrap(), first.sequence);
    assert_eq!(right.unwrap(), second.sequence);
    assert_eq!(other.unwrap(), 1);
    assert_ne!(first.sequence, second.sequence);
    assert!(b.append_event(&third).await.is_err());
    let replay = b.list_tree_events(root, 1, 10).await.unwrap();
    assert_eq!(replay.len(), 3);
    for ((pos, ev), expected) in replay.iter().zip(2i64..) {
        assert_eq!(*pos, expected);
        assert_eq!(
            a.tree_cursor(root, ev.agent_id, ev.sequence).await.unwrap(),
            Some(*pos)
        );
        assert_eq!(
            &b.list_events(ev.agent_id, ev.sequence - 1, 1)
                .await
                .unwrap()[0],
            ev
        );
    }
}

async fn runtime_leases(a: &Store, b: &Store, root: PublicId) {
    async fn status(store: &Store, id: PublicId, lease: Uuid) -> RuntimeLeaseStatus {
        let mut tx = store.begin_resource_write().await.unwrap();
        tx.lock("agent", &id.encode()).await.unwrap();
        let status = tx.lock_runtime_lease(id, lease).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            store.runtime_lease_status(id, Some(lease)).await.unwrap(),
            status
        );
        status
    }
    use RuntimeLeaseStatus::{Active, CancelRequested, Lost};

    let old = a
        .try_acquire_runtime_lock(root, "a", -1)
        .await
        .unwrap()
        .unwrap();
    assert!(!a.renew_runtime_lock(root, old, 90).await.unwrap());
    assert!(!b.owns_runtime_lock(root, old).await.unwrap());
    assert_eq!(status(b, root, old).await, Lost);
    let current = b
        .try_acquire_runtime_lock(root, "b", 90)
        .await
        .unwrap()
        .unwrap();
    let mut agent = row("agent", &root.encode(), "active");
    agent.payload["turn_counter"] = 5.into();
    agent.payload["activity_state"] = "idle".into();
    a.upsert(agent.clone()).await.unwrap();
    assert!(
        a.request_cancel_runtime_lock_if_turn(root, 5)
            .await
            .unwrap()
            .is_none()
    );
    agent.payload["activity_state"] = "running".into();
    a.upsert(agent).await.unwrap();
    assert!(a.has_runtime_lock(root).await.unwrap());
    assert!(
        a.request_cancel_runtime_lock_if_turn(root, 4)
            .await
            .unwrap()
            .is_none()
    );
    assert!(b.renew_runtime_lock(root, current, 90).await.unwrap());
    assert_eq!(status(a, root, old).await, Lost);
    assert_eq!(status(a, root, current).await, Active);
    assert_eq!(
        a.request_cancel_runtime_lock_if_turn(root, 5)
            .await
            .unwrap(),
        Some(current)
    );
    assert_eq!(
        a.request_cancel_runtime_lock(root).await.unwrap(),
        Some(current)
    );
    assert!(!b.renew_runtime_lock(root, current, 90).await.unwrap());
    a.release_runtime_lock(root, old).await.unwrap();
    assert!(b.owns_runtime_lock(root, current).await.unwrap());
    assert_eq!(status(a, root, current).await, CancelRequested);
    b.release_runtime_lock(root, current).await.unwrap();
    assert_eq!(status(a, root, current).await, Lost);
    assert!(a.request_cancel_runtime_lock(root).await.unwrap().is_none());
}

async fn checkpoint_immutability(a: &Store, b: &Store) {
    use cobordum_domain::audit::{
        AuditCategory, AuditOutcome, AuditRecordInput, verify_audit_chain,
    };
    assert_eq!(a.audit_tip().await.unwrap().0, 0);
    let entry = AuditRecordInput {
        org_id: None,
        project_id: None,
        actor_id: None,
        category: AuditCategory::ContractBroker,
        action: "fixture".into(),
        resource_id: None,
        outcome: AuditOutcome::Succeeded,
        trace_id: None,
        sandbox_zone: None,
        details: json!({"value":1}),
        occurred_at: Utc::now(),
    };
    let (one, two) = tokio::join!(a.append(entry.clone()), b.append(entry));
    assert_ne!(one.unwrap().sequence, two.unwrap().sequence);
    let page = AuditLogPort::list(a, None, 0, 10).await.unwrap();
    let verification = verify_audit_chain(&page);
    assert!(verification.valid && verification.entries_checked == 2);
    assert_eq!(b.audit_tip().await.unwrap(), (2, verification.tip_hash));
    let cp = AuditCheckpoint {
        sequence: 1,
        tip_hash: page[0].entry_hash.clone(),
        signed_at: Utc::now(),
        signer_key_id: "fixture".into(),
        hybrid_signature_b64: "fixture".into(),
    };
    let (left, right) = tokio::join!(a.save_checkpoint(cp.clone()), b.save_checkpoint(cp.clone()));
    assert_ne!(left.is_ok(), right.is_ok());
    assert_eq!(a.checkpoint_at(1).await.unwrap(), Some(cp.clone()));
    assert_eq!(b.latest_checkpoint().await.unwrap(), Some(cp.clone()));
    let overflow = AuditLogPort::list(b, None, u64::MAX, 1).await;
    assert!(
        overflow.is_err(),
        "unsigned cursor wrapped and returned {:?} rows",
        overflow.map(|r| r.len())
    );
    for (after, limit) in [(0, 0), (0, 5001), (1_u64 << 53, 1)] {
        assert!(AuditLogPort::list(a, None, after, limit).await.is_err());
    }
    assert!(
        AuditLogPort::list(a, None, (1_u64 << 53) - 1, 5000)
            .await
            .unwrap()
            .is_empty()
    );
    for sequence in [0, 1_u64 << 53, u64::MAX] {
        assert!(
            a.save_checkpoint(AuditCheckpoint {
                sequence,
                ..cp.clone()
            })
            .await
            .is_err()
        );
        assert!(b.checkpoint_at(sequence).await.is_err());
    }
    assert_eq!(a.latest_checkpoint().await.unwrap(), Some(cp));
}

async fn atomic_backlog_edits(a: &Store, b: &Store) {
    use cobordum_ports::storage::BacklogEdit;
    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    let owner = PublicId::new(IdKind::Agent);
    let mut agent = row("agent", &owner.encode(), "active");
    agent.org_id = Some(org.encode());
    agent.project_id = Some(project.encode());
    a.upsert(agent).await.unwrap();
    let ids = [0, 1, 2].map(|_| PublicId::new(IdKind::AgentInput));
    let now = Utc::now();
    for id in ids {
        let mut rec = input(&id.encode(), &id.encode(), "received");
        rec.org_id = Some(org.encode());
        rec.project_id = Some(project.encode());
        rec.parent_id = Some(owner.encode());
        rec.created_at = now;
        rec.payload["delivery_mode"] = "queued".into();
        rec.payload["cancel_open_interactions"] = false.into();
        a.enqueue_input_once(rec, 10).await.unwrap();
    }

    // One edit moves the last row between adjacent ranks. An old cached
    // opening input cannot bypass a steering promotion that wins first.
    let moved = a
        .edit_waiting_input(
            org,
            project,
            owner,
            ids[2],
            BacklogEdit::After(ids[0]),
            vec![],
            &mut [],
            now,
        )
        .await
        .unwrap();
    assert_eq!(moved.payload["backlog_order"], 2);
    let first = ids[0].encode();
    let middle = ids[2].encode();
    let last = ids[1].encode();
    assert_eq!(
        a.get("agent_input", &last).await.unwrap().unwrap().payload["backlog_order"],
        3
    );
    let selected = b
        .edit_waiting_input(
            org,
            project,
            owner,
            ids[1],
            BacklogEdit::Promote,
            vec![],
            &mut [],
            now,
        )
        .await
        .unwrap();
    assert_eq!(selected.payload["original_delivery_mode"], "queued");
    assert_eq!(selected.payload["delivery_mode"], "steering");
    assert_eq!(selected.payload["cancel_open_interactions"], false);
    assert!(
        a.claim_input(&first, &owner.encode(), now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        b.claim_input(&last, &owner.encode(), now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        a.edit_waiting_input(
            org,
            project,
            owner,
            ids[1],
            BacklogEdit::Demote,
            vec![],
            &mut [],
            now
        )
        .await
        .is_err()
    );

    // A worker racing a move can win before the move, or see a new head.
    // It may never claim the row and allow a stale edit to resurrect it.
    let aid = owner.encode();
    let (claimed, edited) = tokio::join!(
        a.claim_input(&first, &aid, now),
        b.edit_waiting_input(
            org,
            project,
            owner,
            ids[0],
            BacklogEdit::Back,
            vec![],
            &mut [],
            now
        ),
    );
    let consumed = claimed.unwrap().is_some();
    assert_ne!(consumed, edited.is_ok());
    let state = b.get("agent_input", &first).await.unwrap().unwrap().state;
    assert_eq!(
        state.as_deref(),
        Some(if consumed { "resolved" } else { "received" })
    );
    assert!(a.claim_input(&middle, &aid, now).await.unwrap().is_some());
}

async fn catalog_edits(a: &Store, b: &Store) {
    let provider = row("provider", "catalog-parent", "active");
    a.upsert(provider.clone()).await.unwrap();
    let mut model = row("configured_model", "model-a", "active");
    model.name = Some("same-name".into());
    model.parent_id = Some(provider.id.clone());
    let mut other = model.clone();
    other.id = "model-b".into();
    let mut snap = row("configured_model_revision", "rev-a", "committed");
    snap.parent_id = Some(model.id.clone());
    let mut other_snap = snap.clone();
    other_snap.id = "rev-b".into();
    other_snap.parent_id = Some(other.id.clone());
    let (left, right) = tokio::join!(
        a.save_catalog_entry(&provider, &[], &model, Some(&snap)),
        b.save_catalog_entry(&provider, &[], &other, Some(&other_snap))
    );
    assert_ne!(left.is_ok(), right.is_ok());
    let (saved, version, discarded) = if left.is_ok() {
        (model, snap, other_snap)
    } else {
        (other, other_snap, snap)
    };
    assert!(
        a.get(&discarded.kind, &discarded.id)
            .await
            .unwrap()
            .is_none()
    );
    let mut edit = saved.clone();
    edit.payload["changed"] = true.into();
    // A conflicting snapshot ID rolls back even a successful update.
    assert!(
        a.save_catalog_entry(
            &provider,
            std::slice::from_ref(&saved),
            &edit,
            Some(&version)
        )
        .await
        .is_err()
    );
    assert_eq!(
        b.get(&saved.kind, &saved.id).await.unwrap(),
        Some(saved.clone())
    );
    a.save_catalog_entry(&provider, std::slice::from_ref(&saved), &edit, None)
        .await
        .unwrap();
    assert!(
        b.save_catalog_entry(&provider, std::slice::from_ref(&saved), &saved, None)
            .await
            .is_err()
    );
    assert_eq!(a.get(&saved.kind, &saved.id).await.unwrap(), Some(edit));
}

async fn owned_prompt_visibility(a: &Store, b: &Store) {
    let owner = row("agent", &PublicId::new(IdKind::Agent).encode(), "active");
    a.upsert(owner.clone()).await.unwrap();
    let mut running = owner.clone();
    running.payload["activity_state"] = "running".into();
    running.payload["turn_counter"] = 1.into();
    let mut prompt = input(
        &PublicId::new(IdKind::AgentInput).encode(),
        "owned-prompt",
        "received",
    );
    prompt.name = None;
    prompt.parent_id = Some(owner.id.clone());
    // Observe the synchronous admission transaction from a separate pool at
    // both intermediate cuts, then force a stale comparison or commit.
    for stale in [true, false] {
        let mut tx = a.begin_resource_write().await.unwrap();
        let queued = tx
            .stage_input(prompt.clone(), 1, vec![], &mut [])
            .await
            .unwrap();
        assert_eq!(queued.payload["backlog_order"], 1);
        assert!(b.get(&prompt.kind, &prompt.id).await.unwrap().is_none());
        let mut consumed = queued.clone();
        consumed.state = Some("resolved".into());
        consumed.payload["state"] = "resolved".into();
        tx.replace(&queued, &consumed).await.unwrap();
        assert!(b.get(&prompt.kind, &prompt.id).await.unwrap().is_none());
        if stale {
            let mut outdated = owner.clone();
            outdated.payload["turn_counter"] = 42.into();
            assert!(tx.replace(&outdated, &running).await.is_err());
            drop(tx);
            assert!(b.get(&prompt.kind, &prompt.id).await.unwrap().is_none());
            assert_eq!(
                b.get(&owner.kind, &owner.id).await.unwrap().as_ref(),
                Some(&owner)
            );
        } else {
            tx.replace(&owner, &running).await.unwrap();
            tx.commit().await.unwrap();
            assert_eq!(
                b.get(&prompt.kind, &prompt.id).await.unwrap(),
                Some(consumed)
            );
            assert_eq!(
                b.get(&owner.kind, &owner.id).await.unwrap().as_ref(),
                Some(&running)
            );
            assert!(
                b.claim_input(&prompt.id, &owner.id, Utc::now())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
}

async fn factory_listing(a: &Store, b: &Store) {
    use cobordum_domain::factory_checkpoint::FactoryRunPhase;
    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    let now = Utc::now();
    let mut ids = Vec::new();
    for i in 0..8 {
        let id = PublicId::new(IdKind::OpenFactoryRun);
        let mut run = row("open_factory_run", &id.encode(), "running");
        run.org_id = Some(org.encode());
        run.project_id = Some(project.encode());
        run.created_at = now;
        // A metadata-only listing also works with an opaque or legacy body.
        run.payload = json!("opaque");
        match i {
            0..=2 => ids.push(id.encode()),
            3 => run.org_id = Some(PublicId::new(IdKind::Organization).encode()),
            4 => run.project_id = Some(PublicId::new(IdKind::Project).encode()),
            5 => run.deleted_at = Some(now),
            6 => run.kind = "different".into(),
            _ => {
                run.state = Some("failed".into());
                run.created_at = now - Duration::seconds(1);
                run.updated_at = now + Duration::seconds(15);
                run.name = Some("other".into());
            }
        }
        a.upsert(run).await.unwrap();
    }
    ids.sort_unstable_by(|a, b| b.cmp(a));
    let first = b
        .page_factory_runs(org, project, None, None, 2)
        .await
        .unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].run_id.encode(), ids[0]);
    assert_eq!(first[1].run_id.encode(), ids[1]);
    assert_eq!(first[0].factory_name, None);
    let cursor = Some((first[1].created_at, first[1].run_id));
    let rest = a
        .page_factory_runs(org, project, None, cursor, 10)
        .await
        .unwrap();
    assert_eq!(rest.len(), 2);
    assert_eq!(rest[0].run_id.encode(), ids[2]);
    assert_eq!(rest[1].status, FactoryRunPhase::Failed);
    assert_eq!(rest[1].factory_name.as_deref(), Some("other"));
    let failed = b
        .page_factory_runs(org, project, Some(FactoryRunPhase::Failed), None, 1)
        .await
        .unwrap();
    assert_eq!(failed, rest[1..]);
    let running = b
        .page_factory_runs(org, project, Some(FactoryRunPhase::Running), cursor, 2)
        .await
        .unwrap();
    assert_eq!(running, rest[..1]);
}

async fn factory_claims(a: &Store, b: &Store, archive: bool) {
    let run_id = PublicId::new(IdKind::OpenFactoryRun).encode();
    let gate_id = PublicId::new(IdKind::AgentInteraction).encode();
    let actor = row("agent", &PublicId::new(IdKind::Agent).encode(), "active");
    a.upsert(actor.clone()).await.unwrap();
    let agents = std::slice::from_ref(&actor);
    let mut run = row("open_factory_run", &run_id, "running");
    run.payload = json!({"version":1,"owner":Uuid::now_v7(),"revision":0});
    assert!(
        a.transition_factory_run(None, run.clone(), None)
            .await
            .unwrap()
    );
    assert!(
        !b.transition_factory_run(None, run.clone(), None)
            .await
            .unwrap()
    );
    let mut gate = row("agent_interaction", &gate_id, "open");
    gate.parent_id = Some(actor.id.clone());
    gate.payload = json!({"state":"open","id":gate_id,"agent_id":actor.id,"project_id":actor.project_id,"destination":{"open_factory_run_id":run_id}});
    let mut paused = run.clone();
    paused.state = Some("paused_on_gate".into());
    paused.payload = json!({"version":1,"owner":null,"revision":1,
        "continuation":{},"report":{"pending_gate":{"interaction_id":gate_id}}});
    for (index, mut changed) in [run.clone(), run.clone()].into_iter().enumerate() {
        if index == 0 {
            changed.created_at += Duration::seconds(1);
        } else {
            changed.name = Some("changed".into());
        }
        changed.state = Some("completed".into());
        changed.payload = json!({"version":1,"owner":null,"revision":1});
        assert!(
            a.transition_factory_run(Some(run.clone()), changed, None)
                .await
                .is_err()
        );
    }
    assert!(
        a.transition_factory_run(Some(run.clone()), paused.clone(), None)
            .await
            .is_err()
    );
    assert!(
        a.transition_factory_run(
            Some(run.clone()),
            paused.clone(),
            Some((None, gate.clone()))
        )
        .await
        .is_err()
    );
    let mut stale_agent = actor.clone();
    stale_agent.payload["turn_counter"] = 99.into();
    assert!(
        !a.transition_factory_run_guarded(
            Some(run.clone()),
            paused.clone(),
            Some((None, gate.clone())),
            &[stale_agent]
        )
        .await
        .unwrap()
    );
    assert_eq!(a.get(&run.kind, &run.id).await.unwrap(), Some(run.clone()));
    assert!(a.get(&gate.kind, &gate.id).await.unwrap().is_none());
    assert!(
        a.transition_factory_run_guarded(
            Some(run.clone()),
            paused.clone(),
            Some((None, gate.clone())),
            agents
        )
        .await
        .unwrap()
    );
    let mut resolved = gate.clone();
    resolved.state = Some("resolved".into());
    resolved.payload["state"] = "resolved".into();
    resolved.payload["resolution"] = json!({"answers":[{"option_indices":[0]}]});
    let mut first = run.clone();
    first.payload["owner"] = json!(Uuid::now_v7());
    first.payload["revision"] = 2.into();
    if archive {
        let mut closed = actor.clone();
        closed.state = Some("archived".into());
        closed.payload["state"] = "archived".into();
        let now = Utc::now();
        {
            let mut active = a.begin_resource_write().await.unwrap();
            assert!(
                active
                    .cancel_archived_factory_gate(&gate, now)
                    .await
                    .is_err()
            );
        }
        {
            // A cancellation based on stale interaction data rolls back the
            // archive and the staged failure, even if the run matched.
            let mut rollback = a.begin_resource_write().await.unwrap();
            rollback.replace(&actor, &closed).await.unwrap();
            let mut stale = gate.clone();
            stale.payload["extra"] = true.into();
            assert!(
                rollback
                    .cancel_archived_factory_gate(&stale, now)
                    .await
                    .is_err()
            );
        }
        for r in [&actor, &paused, &gate] {
            assert_eq!(b.get(&r.kind, &r.id).await.unwrap().as_ref(), Some(r));
        }
        let mut tx = a.begin_resource_write().await.unwrap();
        tx.replace(&actor, &closed).await.unwrap();
        tx.cancel_archived_factory_gate(&gate, now).await.unwrap();
        let (archive, claim) = tokio::join!(
            tx.commit(),
            b.transition_factory_run_guarded(
                Some(paused),
                first,
                Some((Some(gate.clone()), resolved)),
                agents
            )
        );
        archive.unwrap();
        assert!(!claim.unwrap());
        let failed = b.get(&run.kind, &run.id).await.unwrap().unwrap();
        assert_eq!(failed.state.as_deref(), Some("failed"));
        assert_eq!(failed.payload["revision"], 2);
        assert!(failed.payload.get("continuation").is_none());
        let canceled = b.get(&gate.kind, &gate.id).await.unwrap().unwrap();
        assert_eq!(canceled.state.as_deref(), Some("canceled"));
        assert_eq!(canceled.payload["state"], "canceled");
        return;
    }
    let mut second = first.clone();
    second.payload["owner"] = json!(Uuid::now_v7());
    // Neither an acquired lease nor admission to the received queue changes
    // the agent snapshot. A second pool must still see both before claiming.
    let agent_id = PublicId::parse(IdKind::Agent, &actor.id).unwrap();
    let claim = || {
        a.transition_factory_run_guarded(
            Some(paused.clone()),
            first.clone(),
            Some((Some(gate.clone()), resolved.clone())),
            agents,
        )
    };
    let lease = b
        .try_acquire_runtime_lock(agent_id, "another-worker", 60)
        .await
        .unwrap()
        .unwrap();
    assert!(!claim().await.unwrap());
    b.release_runtime_lock(agent_id, lease).await.unwrap();
    let mut queued = input(
        &PublicId::new(IdKind::AgentInput).encode(),
        "before-factory",
        "received",
    );
    queued.parent_id = Some(actor.id.clone());
    let other = b.enqueue_input_once(queued, 5).await.unwrap();
    assert!(!claim().await.unwrap());
    for r in [&actor, &paused, &gate, &other] {
        assert_eq!(b.get(&r.kind, &r.id).await.unwrap().as_ref(), Some(r));
    }
    assert!(
        b.claim_input(&other.id, &actor.id, Utc::now())
            .await
            .unwrap()
            .is_some()
    );
    let mut changed_agent = actor.clone();
    changed_agent.payload["turn_counter"] = 9.into();
    assert!(
        !b.transition_factory_run_guarded(
            Some(paused.clone()),
            first.clone(),
            Some((Some(gate.clone()), resolved.clone())),
            &[changed_agent]
        )
        .await
        .unwrap()
    );
    assert_eq!(
        a.get(&run.kind, &run_id).await.unwrap(),
        Some(paused.clone())
    );
    let mut stale = gate.clone();
    stale.payload["changed"] = true.into();
    assert!(
        !a.transition_factory_run_guarded(
            Some(paused.clone()),
            first.clone(),
            Some((Some(stale), resolved.clone())),
            agents,
        )
        .await
        .unwrap()
    );
    assert_eq!(
        b.get(&run.kind, &run_id).await.unwrap(),
        Some(paused.clone())
    );
    let mut foreign = resolved.clone();
    foreign.project_id = Some("different".into());
    assert!(
        a.transition_factory_run_guarded(
            Some(paused.clone()),
            first.clone(),
            Some((Some(gate.clone()), foreign)),
            agents,
        )
        .await
        .is_err()
    );
    assert_eq!(
        b.get(&gate.kind, &gate_id).await.unwrap(),
        Some(gate.clone())
    );
    let (left, right) = tokio::join!(
        a.transition_factory_run_guarded(
            Some(paused.clone()),
            first.clone(),
            Some((Some(gate.clone()), resolved.clone())),
            agents,
        ),
        b.transition_factory_run_guarded(
            Some(paused.clone()),
            second.clone(),
            Some((Some(gate.clone()), resolved.clone())),
            agents,
        )
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_ne!(left, right);
    assert_eq!(a.get(&gate.kind, &gate_id).await.unwrap(), Some(resolved));
    let (winner, loser) = if left {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(
        b.get(&run.kind, &run_id).await.unwrap(),
        Some(winner.clone())
    );
    let mut done = winner.clone();
    done.payload["revision"] = 3.into();
    done.payload["owner"] = json!(null);
    done.state = Some("completed".into());
    assert!(
        !b.transition_factory_run(Some(loser), done.clone(), None)
            .await
            .unwrap()
    );
    assert!(
        a.transition_factory_run(Some(winner), done.clone(), None)
            .await
            .unwrap()
    );
    assert!(
        a.transition_factory_run(Some(done), run, None)
            .await
            .is_err()
    );
}

async fn exact_snapshot_cas(a: &Store, b: &Store) {
    let mut before = row("machine", "m", "online");
    before.state = None; // nullable resource state is a valid precondition
    let mut left = before.clone();
    left.payload["owner"] = "left".into();
    let mut right = before.clone();
    right.payload["owner"] = "right".into();
    assert!(
        a.compare_and_write(vec![(None, before.clone())])
            .await
            .unwrap()
    );
    let (one, two) = tokio::join!(
        a.compare_and_write(vec![(Some(before.clone()), left)]),
        b.compare_and_write(vec![(Some(before.clone()), right)]),
    );
    assert_ne!(one.unwrap(), two.unwrap());
    let current = a.get("machine", "m").await.unwrap().unwrap();
    // Updating the same row at exactly the same timestamp must still be
    // detected, rolling back a preceding insert in the same transaction.
    let inserted = row("agent", "rollback", "active");
    assert!(
        !b.compare_and_write(vec![(None, inserted), (Some(before), current.clone())])
            .await
            .unwrap()
    );
    assert!(a.get("agent", "rollback").await.unwrap().is_none());
    let mut moved = current.clone();
    moved.org_id = Some("foreign".into());
    assert!(
        a.compare_and_write(vec![(Some(current.clone()), moved)])
            .await
            .is_err()
    );
    assert!(
        a.compare_and_write(vec![(Some(current.clone()), current.clone())])
            .await
            .unwrap()
    );
    b.soft_delete("machine", "m").await.unwrap();
    assert!(!a.compare_and_write(vec![(None, current)]).await.unwrap());
}

async fn cron_and_prepared_claims(a: &Store, b: &Store) {
    let owner = "cron-agent";
    let profile = row("agent_profile", "cron-profile", "active");
    let mut launch = row("agent", owner, "active");
    launch.payload["agent_profile_id"] = profile.id.clone().into();
    launch.payload["activity_state"] = "idle".into();
    let mut before = row("cron_trigger", "cron", "enabled");
    before.payload["next_fire_at"] = 1.into();
    let mut after = before.clone();
    after.payload["next_fire_at"] = 2.into();
    let mut message = input("cron-message", "one-occurrence", "received");
    message.parent_id = Some(owner.into());
    message.payload["delivery_mode"] = "queued".into();
    let transition = (before.clone(), after.clone());
    let dependency = Some((profile.clone(), launch.clone()));
    a.upsert(profile).await.unwrap();
    a.upsert(before.clone()).await.unwrap();
    // Rejecting admission rolls back both the profile launch and schedule.
    let err = b
        .commit_cron_input(transition.clone(), dependency.clone(), message.clone(), 0)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentBacklogFull);
    assert_eq!(a.get("cron_trigger", "cron").await.unwrap(), Some(before));
    assert!(a.get("agent", owner).await.unwrap().is_none());
    let (one, two) = tokio::join!(
        a.commit_cron_input(transition.clone(), dependency.clone(), message.clone(), 1),
        b.commit_cron_input(transition, dependency, message.clone(), 1),
    );
    assert_ne!(one.unwrap().is_some(), two.unwrap().is_some());
    assert_eq!(a.get("cron_trigger", "cron").await.unwrap(), Some(after));

    let mut running = launch.clone();
    running.payload["activity_state"] = "running".into();
    let now = Utc::now();
    let change = Some((launch.clone(), running.clone()));
    assert!(
        a.claim_prepared_input(&message.id, owner, now, Some("steering"), change.clone())
            .await
            .unwrap()
            .is_none()
    );
    // A worker can lose its generation after staging the claim but before
    // publishing the input event. Dropping that transaction restores both
    // rows. A different pool can still admit the same queue head.
    let queued = b.get("agent_input", &message.id).await.unwrap();
    {
        let mut tx = a.begin_resource_write().await.unwrap();
        assert!(
            tx.stage_input_claim(&message.id, owner, now, Some("queued"), change.clone())
                .await
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(b.get("agent_input", &message.id).await.unwrap(), queued);
    assert_eq!(b.get("agent", owner).await.unwrap(), Some(launch));
    assert!(
        b.claim_prepared_input(&message.id, owner, now, Some("queued"), change)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(a.get("agent", owner).await.unwrap(), Some(running));
    assert_eq!(
        a.get("agent_input", &message.id)
            .await
            .unwrap()
            .unwrap()
            .payload["state"],
        "resolved"
    );
}

async fn postgres_listener_lifecycle(a: &Store, b: &Store) {
    use cobordum_adapters::event_bus::PostgresNotifyEventBus;
    use cobordum_domain::events::{ContentBlock, SseStreamEvent};
    use cobordum_ports::event_bus::{EventBusPort, WorkerControlSignal};
    use futures::StreamExt as _;
    use std::{sync::Arc, time::Duration};
    use tokio::time::timeout;

    let receiver = Arc::new(PostgresNotifyEventBus::new(a.pg_pool().unwrap().clone()));
    let sender = PostgresNotifyEventBus::new(b.pg_pool().unwrap().clone());
    receiver.spawn_listener();
    receiver.spawn_listener();
    let root = PublicId::new(IdKind::Agent);
    let mut control = receiver.subscribe_control().await.unwrap();
    let mut events = receiver.subscribe_agent_stream(root).await.unwrap();
    // Wait for LISTEN to become active using the public bus contract.
    timeout(Duration::from_secs(3), async {
        loop {
            sender
                .publish_control(WorkerControlSignal::WakeAgent { agent_id: root })
                .await
                .unwrap();
            if let Ok(Some(WorkerControlSignal::WakeAgent { agent_id })) =
                timeout(Duration::from_millis(50), control.next()).await
                && agent_id == root
            {
                break;
            }
        }
    })
    .await
    .unwrap();

    let mut large = event(root, PublicId::new(IdKind::Agent));
    if let AgentEventPayload::AgentInput { content_blocks, .. } = &mut large.payload {
        content_blocks.push(ContentBlock::Text {
            text: "payload".repeat(1500),
            metadata: None,
        });
    }
    b.append_sequenced_event(&mut large).await.unwrap();
    let frame = SseStreamEvent::AgentEvent(large);
    sender
        .publish_agent_stream(root, frame.clone())
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), events.next())
            .await
            .unwrap(),
        Some(frame)
    );
    let weak = Arc::downgrade(&receiver);
    drop(receiver);
    assert!(weak.upgrade().is_none());
    // The listener must release its remaining references even while idle.
    assert!(
        timeout(Duration::from_secs(3), events.next())
            .await
            .unwrap()
            .is_none()
    );
}

/// Two separate writers observe one remaining message slot. Quota covers
/// delivered and waiting peer messages, independently of backlog capacity.
async fn peer_message_quota(a: &Store, b: &Store) {
    let mut target = row("agent", "recipient", "active");
    target.payload["swarm_max_messages_per_agent"] = 1.into();
    a.upsert(target).await.unwrap();
    let message = |id: &str, sender: &str| {
        let mut rec = input(id, id, "received");
        rec.parent_id = Some("recipient".into());
        rec.payload["content_blocks"] = json!([{
            "type":"text", "text":JSON_TEXT, "metadata":{"from_agent_id":sender}
        }]);
        rec
    };
    let mut opening = input("opening", "opening", "received");
    opening.parent_id = Some("recipient".into());
    a.enqueue_input_once(opening, 8).await.unwrap();
    let (left, right) = tokio::join!(
        a.enqueue_input_once(message("left-peer", "left"), 8),
        b.enqueue_input_once(message("right-peer", "right"), 8),
    );
    let (winner, rejected) = match (left, right) {
        (Ok(winner), Err(rejected)) | (Err(rejected), Ok(winner)) => (winner, rejected),
        other => panic!("expected exactly one admitted peer message, got {other:?}"),
    };
    assert_eq!(rejected.code, ErrorCode::AgentBacklogFull);
    // Duplicate lookup precedes the quota check.
    let mut retry = winner.clone();
    retry.id = "peer-replay".into();
    assert_eq!(b.enqueue_input_once(retry, 8).await.unwrap().id, winner.id);
    // A canceled input releases its slot.
    assert!(
        a.transition_state(
            "agent_input",
            &winner.id,
            "received",
            "canceled",
            Utc::now()
        )
        .await
        .unwrap()
    );
    let saved = b
        .enqueue_input_once(message("replacement", "left"), 8)
        .await
        .unwrap();
    assert!(
        a.transition_state("agent_input", &saved.id, "received", "resolved", Utc::now())
            .await
            .unwrap()
    );
    assert_eq!(
        b.enqueue_input_once(message("overflow", "right"), 8)
            .await
            .unwrap_err()
            .code,
        ErrorCode::AgentBacklogFull
    );
    // Atomically retire the payload while another client retries. The
    // retry must either see the original or the spent key, never a new row.
    let row = a.get("agent_input", &saved.id).await.unwrap().unwrap();
    let mut stale = row.clone();
    stale.updated_at -= Duration::seconds(1);
    assert!(!b.retire_input(&stale, Utc::now()).await.unwrap());
    let mut retry = message("replacement", "left");
    retry.id = "retry-replacement".into();
    let (retired, concurrent) = tokio::join!(
        a.retire_input(&row, Utc::now()),
        b.enqueue_input_once(retry.clone(), 8)
    );
    assert!(retired.unwrap());
    match concurrent {
        Ok(existing) => assert_eq!(existing.id, saved.id),
        Err(e) => assert_eq!(e.code, ErrorCode::IdempotencyKeyConflict),
    }
    let receipt = b
        .get("agent_input_receipt", &saved.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.payload, json!({}));
    assert_ne!(receipt.name, saved.name);
    assert_eq!(
        b.enqueue_input_once(retry, 8).await.unwrap_err().code,
        ErrorCode::IdempotencyKeyConflict
    );
    assert_eq!(
        a.enqueue_input_once(message("after-cleanup", "right"), 8)
            .await
            .unwrap_err()
            .code,
        ErrorCode::AgentBacklogFull
    );
    // The same key still admits a different agent or input kind.
    let mut elsewhere = input("elsewhere", "replacement", "received");
    elsewhere.parent_id = Some("owner".into());
    assert_eq!(
        b.enqueue_input_once(elsewhere, 50).await.unwrap().id,
        "elsewhere"
    );
    let mut response = input("response", "replacement", "received");
    response.parent_id = Some("recipient".into());
    response.payload["input_kind"] = "interaction_response".into();
    assert_eq!(
        b.enqueue_input_once(response, 8).await.unwrap().id,
        "response"
    );
}

async fn pending_inputs(a: &Store, b: &Store) {
    use cobordum_ports::storage::{PendingInputs, response_input_key};
    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    let agent = PublicId::new(IdKind::Agent);
    let mut owner = row("agent", &agent.encode(), "active");
    owner.org_id = Some(org.encode());
    owner.project_id = Some(project.encode());
    owner.payload = json!({"turn_counter": 4, "activity_state":"waiting_on_interaction"});
    a.upsert(owner.clone()).await.unwrap();
    let make = |name: &str, state: &str, key: Option<String>, kind: &str| {
        let mut item = row("agent_input", name, state);
        item.org_id = owner.org_id.clone();
        item.project_id = owner.project_id.clone();
        item.parent_id = Some(agent.encode());
        item.name = key;
        item.payload["input_kind"] = json!(kind);
        if kind == "content" {
            item.payload["content_blocks"] = json!([{"type":"text","text":JSON_TEXT}]);
        }
        item
    };
    let key = response_input_key(4);
    let waiting = PendingInputs::Response(4);
    let list = |kind| b.pending_inputs(org, project, agent, kind);
    let now = Utc::now();
    let mut wrong = make("foreign", "received", None, "content");
    wrong.project_id = Some(PublicId::new(IdKind::Project).encode());
    let ordinary = make("same-key", "resolved", Some(key.clone()), "content");
    let legacy = make("unnamed", "received", None, "interaction_response");
    let keyed = make("named", "received", Some(key), "interaction_response");
    for item in [
        wrong,
        ordinary.clone(),
        legacy.clone(),
        make(
            "other-turn",
            "received",
            Some(response_input_key(3)),
            "interaction_response",
        ),
        make("reminder", "scheduled", None, "content"),
    ] {
        a.upsert(item).await.unwrap();
    }
    assert_eq!(list(PendingInputs::Received).await.unwrap().len(), 2);
    assert_eq!(
        list(PendingInputs::ReceivedAndScheduled)
            .await
            .unwrap()
            .len(),
        3
    );
    assert_eq!(list(waiting).await.unwrap(), std::slice::from_ref(&legacy));
    assert!(a.retire_input(&ordinary, now).await.unwrap());
    assert_eq!(list(waiting).await.unwrap(), std::slice::from_ref(&legacy));
    a.upsert(keyed.clone()).await.unwrap();
    assert_eq!(list(waiting).await.unwrap(), std::slice::from_ref(&keyed));
    b.claim_input(&keyed.id, &owner.id, now)
        .await
        .unwrap()
        .unwrap();
    assert!(list(waiting).await.unwrap().is_empty());
    let consumed = a.get("agent_input", &keyed.id).await.unwrap().unwrap();
    assert!(a.retire_input(&consumed, now).await.unwrap());
    assert!(list(waiting).await.unwrap().is_empty());
    // A worker holding the legacy ID since before the keyed response was
    // issued must also lose the authoritative claim under the agent lock.
    assert!(
        b.claim_input(&legacy.id, &owner.id, now)
            .await
            .unwrap()
            .is_none()
    );
}

async fn retained_inputs(a: &Store, b: &Store) {
    let owner = "older-owner";
    a.upsert(row("agent", owner, "active")).await.unwrap();
    let cutoff = Utc::now() - Duration::days(30);
    let expired = cutoff - Duration::nanoseconds(1);
    for (name, state, time, order) in [
        ("expired-c", "resolved", expired, 80),
        ("expired-a", "consumed", expired, 100),
        ("expired-b", "canceled", expired, 90),
        ("removed", "resolved", expired, 900),
        ("future", "scheduled", expired, 60),
        ("boundary", "resolved", cutoff, 5),
    ] {
        let mut item = input(name, name, state);
        item.parent_id = Some(owner.into());
        item.created_at = expired;
        item.updated_at = time;
        item.deleted_at = (name == "removed").then_some(cutoff);
        item.payload["backlog_order"] = order.into();
        a.upsert(item).await.unwrap();
    }
    // Preserve the maximum across terminal rows, while counting only the
    // requested backlog and ignoring a higher rank on a deleted input.
    let mut next = input("next-order", "next-order", "received");
    next.parent_id = Some(owner.into());
    let latest = b.enqueue_input_once(next, 1).await.unwrap();
    assert_eq!(latest.payload["backlog_order"], 101);
    let page = a.expired_inputs(cutoff, None, 2).await.unwrap();
    assert_eq!(
        page.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["expired-a", "expired-b"]
    );
    let cursor = Some((page[1].updated_at, page[1].id.clone()));
    for item in page {
        assert!(b.retire_input(&item, cutoff).await.unwrap());
    }
    let rest = a.expired_inputs(cutoff, cursor, 2).await.unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].id, "expired-c");
}

async fn continuation_controls(a: &Store, b: &Store) {
    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    let agent = PublicId::new(IdKind::Agent);
    let turn = PublicId::new(IdKind::AgentTurn);
    let other = PublicId::new(IdKind::AgentTurn);
    let item = |kind: &str, name: &str, state: &str, turn: PublicId| {
        let mut r = row(kind, name, state);
        r.org_id = Some(org.encode());
        r.project_id = Some(project.encode());
        r.parent_id = Some(agent.encode());
        r.payload["turn_id"] = turn.encode().into();
        r
    };
    let mut ready = item("tool_call", "active", "ready", turn);
    ready.payload["input"] = json!({"query":[JSON_TEXT]});
    let mut unknown = item("tool_call", "unknown", "ready", other);
    unknown.state = None;
    for r in [
        ready.clone(),
        unknown,
        item("tool_call", "current", "completed", turn),
        item("tool_call", "past", "completed", other),
        item("tool_call", "sibling", "running", other),
        item("agent_interaction", "form", "open", turn),
        item("agent_interaction", "old-form", "resolved", turn),
        item("agent_interaction", "standalone", "pending", other),
    ] {
        a.upsert(r).await.unwrap();
    }
    for (index, field) in ["org", "project", "parent", "deleted"].iter().enumerate() {
        for state in ["ready", "completed"] {
            let mut r = item(
                "tool_call",
                &format!("foreign-{index}-{state}"),
                state,
                turn,
            );
            match *field {
                "org" => r.org_id = Some("different-org".into()),
                "project" => r.project_id = Some("different-project".into()),
                "parent" => r.parent_id = Some("different-agent".into()),
                _ => r.deleted_at = Some(Utc::now()),
            }
            a.upsert(r).await.unwrap();
        }
    }
    let ids = |rows: Vec<StoredResource>| {
        let mut ids: Vec<_> = rows.into_iter().map(|r| r.id).collect();
        ids.sort();
        ids
    };
    let pending = || b.pending_controls(org, project, agent, true);
    assert_eq!(
        ids(b
            .pending_controls(org, project, agent, false)
            .await
            .unwrap()),
        ["active", "sibling", "unknown"]
    );
    let expected = ["active", "form", "sibling", "standalone", "unknown"];
    assert_eq!(ids(pending().await.unwrap()), expected);
    // A completing tool must be visible while the transaction also sees
    // siblings, including unknown states. An aborted update stays pending.
    {
        let mut tx = a.begin_resource_write().await.unwrap();
        let mut completed = ready.clone();
        completed.state = Some("completed".into());
        completed.payload["state"] = "completed".into();
        completed.payload["output_text"] = JSON_TEXT.into();
        tx.replace(&ready, &completed).await.unwrap();
        let calls = tx
            .continuation_calls(org, project, agent, turn)
            .await
            .unwrap();
        assert_eq!(calls[0], completed);
        assert_eq!(ids(calls), ["active", "current", "sibling", "unknown"]);
    }
    assert_eq!(ids(pending().await.unwrap()), expected);
}
