//! Expired evidence disappears only once no replay can depend on it.
use super::*;

async fn seed(store: &Store, kind: &str, id: &str, state: &str, age_days: i64) -> StoredResource {
    let mut item = row(kind, id, state);
    item.created_at -= Duration::days(age_days);
    item.updated_at = item.created_at;
    store.upsert(item.clone()).await.unwrap();
    item
}

pub(super) async fn execution_handoffs(a: &Store, b: &Store) {
    let (grant, receipt, tool) = ("execution_grant", "execution_receipt", "tool_call");
    for (name, state, tool_state, age) in [
        ("done", "completed", Some("completed"), 20),
        ("rejected", "rejected", Some("completed"), 19),
        ("orphan", "canceled", None, 18),
        ("recent", "completed", Some("completed"), 13),
        ("open-tool", "completed", Some("running"), 20),
        ("pending", "pending", Some("completed"), 20),
        ("running", "running", Some("completed"), 20),
    ] {
        let tool_id = format!("purge-tool-{name}");
        if let Some(state) = tool_state {
            seed(a, tool, &tool_id, state, age).await;
        }
        let mut item = seed(a, grant, name, state, age).await;
        item.payload = json!({"tool_call_id":tool_id,"intent":{"arguments":JSON_TEXT}});
        a.upsert(item).await.unwrap();
        if state == "completed" {
            seed(a, receipt, name, "completed", age).await;
        }
    }
    // Deleting a project marks its grants as deleted and leaves the receipts.
    let mut removed = seed(a, grant, "removed", "completed", 17).await;
    removed.deleted_at = Some(removed.updated_at);
    a.upsert(removed).await.unwrap();
    seed(a, receipt, "removed", "completed", 17).await;
    // Completed long after it was created. The later time counts.
    let mut late = seed(a, grant, "late", "completed", 20).await;
    late.updated_at = Utc::now();
    a.upsert(late).await.unwrap();

    let cutoff = Utc::now() - Duration::days(14);
    // The oldest eligible grant goes first, together with its receipt.
    assert_eq!(b.purge_execution_handoffs(cutoff, 1).await.unwrap(), 2);
    assert!(b.get(grant, "done").await.unwrap().is_none());
    assert!(b.get(receipt, "done").await.unwrap().is_none());
    assert!(b.get(grant, "rejected").await.unwrap().is_some());
    assert_eq!(b.purge_execution_handoffs(cutoff, 100).await.unwrap(), 4);
    assert!(b.get(receipt, "removed").await.unwrap().is_none());
    assert_eq!(a.purge_execution_handoffs(cutoff, 100).await.unwrap(), 0);
    let left = |kind| async move {
        let mut tx = a.begin_resource_write().await.unwrap();
        let rows = tx.list(kind, ResourceFilter::default()).await.unwrap();
        rows.into_iter().map(|r| r.id).collect::<Vec<_>>()
    };
    let kept = ["late", "open-tool", "pending", "recent", "running"];
    assert_eq!(left(grant).await, kept);
    assert_eq!(left(receipt).await, ["open-tool", "recent"]);
}

pub(super) async fn process_reports(a: &Store, b: &Store) {
    let kind = "daemon_process_report";
    let report = async |process: &str, age| {
        let mut item = seed(a, kind, &format!("{process}:{age}"), "committed", age).await;
        item.parent_id = Some(process.into());
        a.upsert(item).await.unwrap();
    };
    for state in [
        "exited", "failed", "killed", "unknown", "running", "queued", "other",
    ] {
        seed(a, "process", &format!("purge-{state}"), state, 30).await;
        report(&format!("purge-{state}"), 20).await;
        report(&format!("purge-{state}"), 13).await;
    }
    report("purge-missing", 20).await;
    let cutoff = Utc::now() - Duration::days(14);
    assert_eq!(b.purge_process_reports(cutoff, 2).await.unwrap(), 2);
    assert_eq!(b.purge_process_reports(cutoff, 100).await.unwrap(), 3);
    assert_eq!(a.purge_process_reports(cutoff, 100).await.unwrap(), 0);
    // Ten recent or live receipts remain, including an unrecognized state.
    for state in ["running", "queued", "other"] {
        let id = format!("purge-{state}:20");
        assert!(b.get(kind, &id).await.unwrap().is_some());
    }
    assert_eq!(b.count_live(kind, None).await.unwrap(), 10);
}
