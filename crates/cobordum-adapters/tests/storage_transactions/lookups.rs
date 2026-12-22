//! Narrow reads must return exactly the rows of the broad read they replace.
use super::*;

pub(super) async fn scoped_lists(a: &Store, b: &Store) {
    const KIND: &str = "list_fixture";
    let values = |x: &str| [None, Some(format!("{x}1")), Some(format!("{x}2"))];
    let mut all = Vec::new();
    for org in values("org") {
        for project in values("project") {
            for parent in values("parent") {
                for deleted in [false, true] {
                    let mut item = row(KIND, &format!("row-{:02}", 60 - all.len()), "active");
                    item.created_at += Duration::milliseconds(all.len() as i64);
                    item.updated_at = item.created_at;
                    item.org_id.clone_from(&org);
                    item.project_id.clone_from(&project);
                    item.parent_id.clone_from(&parent);
                    item.deleted_at = deleted.then_some(item.created_at);
                    a.upsert(item.clone()).await.unwrap();
                    all.push(item);
                }
            }
        }
    }
    let ids = |rows: Vec<StoredResource>| rows.into_iter().map(|r| r.id).collect::<Vec<_>>();
    for org in [None, Some("org1")] {
        for project in [None, Some("project1")] {
            for parent in [None, Some("parent1")] {
                let matching = |include_deleted| {
                    let mut rows = all.clone();
                    rows.retain(|r| {
                        (org.is_none() || r.org_id.as_deref() == org)
                            && (project.is_none() || r.project_id.as_deref() == project)
                            && (parent.is_none() || r.parent_id.as_deref() == parent)
                            && (include_deleted || r.deleted_at.is_none())
                    });
                    ids(rows)
                };
                for deleted in [false, true] {
                    let found = ResourceStorePort::list(b, KIND, org, project, parent, deleted)
                        .await
                        .unwrap();
                    assert_eq!(ids(found), matching(deleted));
                }
                let filter = ResourceFilter {
                    org_id: org,
                    project_id: project,
                    parent_id: parent,
                    ..Default::default()
                };
                let mut tx = b.begin_resource_write().await.unwrap();
                let mut expected = matching(false);
                expected.sort();
                assert_eq!(ids(tx.list(KIND, filter).await.unwrap()), expected);
            }
        }
    }
    // A bound value is data, never part of the statement.
    let quoted = Some("' OR '1'='1");
    assert!(
        ResourceStorePort::list(b, KIND, quoted, None, None, true)
            .await
            .unwrap()
            .is_empty()
    );

    let mut named = row(KIND, "named", "active");
    named.name = Some("shared".into());
    let mut removed = named.clone();
    removed.id = "removed".into();
    removed.created_at -= Duration::hours(1);
    removed.deleted_at = Some(removed.created_at);
    a.upsert(removed).await.unwrap();
    assert!(
        b.find_by_name(KIND, None, None, "shared")
            .await
            .unwrap()
            .is_none()
    );
    a.upsert(named.clone()).await.unwrap();
    for (org, found) in [(None, true), (Some("org"), true), (Some("org1"), false)] {
        let live = b.find_by_name(KIND, org, None, "shared").await.unwrap();
        assert_eq!(live.map(|r| r.id), found.then(|| named.id.clone()));
    }
}

pub(super) async fn usage_window(a: &Store, b: &Store) {
    let org = PublicId::new(IdKind::Organization);
    let bound = Utc::now() - Duration::hours(2);
    let kind = "model_usage_record";
    for (id, offset, owner, deleted) in [
        ("before", -1, org, false),
        ("exact", 0, org, false),
        ("after", 1, org, false),
        ("gone", 1, org, true),
        ("foreign", 1, PublicId::new(IdKind::Organization), false),
    ] {
        let mut usage = row(kind, &format!("window-{id}"), "committed");
        usage.org_id = Some(owner.encode());
        usage.created_at = bound + Duration::nanoseconds(offset);
        usage.deleted_at = deleted.then_some(usage.created_at);
        a.upsert(usage).await.unwrap();
    }
    for (since, expected) in [
        (Some(bound), vec!["window-exact", "window-after"]),
        (None, vec!["window-before", "window-exact", "window-after"]),
    ] {
        let rows = b.usage_since(org, since).await.unwrap();
        let ids: Vec<_> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, expected);
    }
}

pub(super) async fn actor_identities(a: &Store, b: &Store) {
    let org = PublicId::new(IdKind::Organization);
    let project = PublicId::new(IdKind::Project);
    let other = PublicId::new(IdKind::Project);
    let prefix = "x".repeat(200);
    // The escape text must not be confused with the character it denotes.
    let literal = "literal\\u0000end".to_owned();
    let long = (format!("{prefix}1"), format!("{prefix}2"));
    for (id, scope, tenant, external) in [
        ("actor-a", project, json!(null), "same"),
        ("actor-b", project, json!("tenant"), "same"),
        ("actor-c", other, json!(null), "same"),
        ("actor-d", project, json!(null), literal.as_str()),
        ("actor-e", project, json!(null), long.0.as_str()),
        ("actor-f", project, json!(null), long.1.as_str()),
        ("actor-g", project, json!(null), "é\"\\🌱"),
        ("actor-h", project, json!(null), "deleted"),
    ] {
        let mut actor = row("actor", id, "active");
        actor.org_id = Some(org.encode());
        actor.project_id = Some(scope.encode());
        actor.payload = json!({"kind":"external","provider_tenant_id":tenant,"external_id":external,
            "metadata":{"note":JSON_TEXT}});
        actor.deleted_at = (external == "deleted").then_some(actor.created_at);
        a.upsert(actor).await.unwrap();
    }
    let mut tx = b.begin_resource_write().await.unwrap();
    for (scope, external, expected) in [
        (project, "same", vec!["actor-a", "actor-b"]),
        (other, "same", vec!["actor-c"]),
        (project, &literal, vec!["actor-d"]),
        (project, &long.0, vec!["actor-e"]),
        (project, "é\"\\🌱", vec!["actor-g"]),
        (project, "deleted", vec![]),
        (project, "missing", vec![]),
    ] {
        let mut rows = tx
            .actors_by_external_id(org, scope, external)
            .await
            .unwrap();
        // Long legacy IDs may share a candidate set. The caller compares.
        rows.retain(|r| r.payload["external_id"] == external);
        let ids: Vec<_> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, expected, "{external}");
    }
}

pub(super) async fn latest_checkpoint(a: &Store, b: &Store) {
    let owner = PublicId::new(IdKind::Agent);
    let mut saved = event(owner, owner);
    a.append_sequenced_event(&mut saved).await.unwrap();
    assert!(b.latest_context_checkpoint(owner).await.unwrap().is_none());
    for summary in ["old", "new"] {
        let mut checkpoint = event(owner, owner);
        checkpoint.event_kind = AgentEventKind::ContextCheckpoint;
        checkpoint.is_opening_event = false;
        checkpoint.payload = AgentEventPayload::ContextCheckpoint {
            context_checkpoint_id: PublicId::new(IdKind::ContextCheckpoint),
            summarized_through_event_sequence: 1,
            summary: summary.into(),
        };
        a.append_sequenced_event(&mut checkpoint).await.unwrap();
        a.append_sequenced_event(&mut event(owner, owner))
            .await
            .unwrap();
        assert_eq!(
            b.latest_context_checkpoint(owner).await.unwrap(),
            Some(checkpoint)
        );
    }
}

/// SQLite stores NUL and PostgreSQL does not. Neither may report a server
/// failure for a value that a caller can submit.
pub(super) async fn unstorable_text(a: &Store) {
    let mut named = row("list_fixture", "nul-name", "active");
    named.name = Some("a\0b".into());
    let mut tx = a.begin_resource_write().await.unwrap();
    for result in [
        a.get("actor", "a\0b").await.map(|_| ()),
        a.find_by_name("actor", None, None, "a\0b")
            .await
            .map(|_| ()),
        tx.insert(&named).await,
    ] {
        if let Err(error) = result {
            assert_eq!(error.code, ErrorCode::ValidationFailed);
        }
    }
}
