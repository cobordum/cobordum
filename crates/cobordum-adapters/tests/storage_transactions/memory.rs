use super::*;
use bytes::Bytes;
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::memory::{MAX_MEMORY_FILE_BYTES, MemoryStore, content_digest};
use cobordum_ports::storage::{BlobStorePort, MemoryFileStorePort, MemoryFileWrite};

fn write<'a>(content: &'static [u8], expected: Option<&'a str>) -> MemoryFileWrite<'a> {
    MemoryFileWrite {
        content: Bytes::from_static(content),
        expected_digest: expected,
        force: false,
        append: false,
        agent_mount: Some("notes"),
    }
}

async fn count(store: &Store, id: PublicId, expected: usize) {
    let owner = store
        .get("memory_store", &id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.payload["file_count"], expected);
    assert_eq!(store.list_files(id, None).await.unwrap().len(), expected);
}

pub(super) async fn memory_transactions(a: &Store, b: &Store) {
    let now = Utc::now();
    let id = PublicId::new(IdKind::MemoryStore);
    let mut rec = row("memory_store", &id.encode(), "active");
    let store = MemoryStore {
        id,
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        name: "notes".into(),
        description: String::new(),
        agent_access: MemoryStoreAccess::ReadWrite,
        file_count: 81, // legacy metadata can be stale
        created_at: now,
        updated_at: now,
    };
    rec.org_id = Some(store.org_id.encode());
    rec.project_id = Some(store.project_id.encode());
    rec.parent_id = rec.project_id.clone();
    rec.name = Some(store.name.clone());
    rec.payload = json!(store);
    a.upsert(rec).await.unwrap();
    learning_publication(a, b, &store).await;

    let path = "notes/todo.md";
    let (left, right) = tokio::join!(
        a.write_file_cas(id, path, write(b"left", None), now),
        b.write_file_cas(id, path, write(b"right", None), now),
    );
    let (winner, loser) = if left.is_ok() {
        (left, right)
    } else {
        (right, left)
    };
    let digest = winner.unwrap();
    let err = loser.unwrap_err();
    assert_eq!(err.code, ErrorCode::ExpectedDigestRequired);
    assert_eq!(err.current_digest.as_ref(), Some(&digest));
    let (saved, actual) = a.read_file(id, path).await.unwrap().unwrap();
    assert_eq!(digest, actual);
    assert_eq!(actual, content_digest(&saved));
    let before = a.list_files(id, None).await.unwrap();
    // A replay of already-persisted content must not advance the timestamp.
    let replay = MemoryFileWrite {
        content: saved,
        ..write(b"", Some("stale"))
    };
    assert_eq!(
        b.write_file_cas(id, path, replay, now + Duration::seconds(1))
            .await
            .unwrap(),
        actual
    );
    assert_eq!(before, b.list_files(id, None).await.unwrap());
    count(a, id, 1).await;

    let (left, right) = tokio::join!(
        a.write_file_cas(id, path, write(b"a", Some(&digest)), now),
        b.write_file_cas(id, path, write(b"b", Some(&digest)), now),
    );
    let (winner, loser) = if left.is_ok() {
        (left, right)
    } else {
        (right, left)
    };
    let digest = winner.unwrap();
    let err = loser.unwrap_err();
    assert_eq!(err.code, ErrorCode::FileContentConflict);
    assert_eq!(err.current_digest.as_ref(), Some(&digest));

    let (replacement, removal) = tokio::join!(
        a.write_file_cas(id, path, write(b"replacement", Some(&digest)), now),
        b.delete_file_cas(id, path, Some(&digest), now),
    );
    match (replacement, removal) {
        (Ok(next), Err(e)) => {
            assert_eq!(e.code, ErrorCode::FileContentConflict);
            assert_eq!(e.current_digest.as_ref(), Some(&next));
            assert_eq!(b.read_file(id, path).await.unwrap().unwrap().1, next);
            a.delete_file_cas(id, path, Some(&next), now).await.unwrap();
        }
        (Err(e), Ok(())) => {
            assert_eq!(e.code, ErrorCode::FileContentConflict);
            assert!(e.current_digest.is_none());
        }
        results => panic!("write and delete should have one winner: {results:?}"),
    }
    count(b, id, 0).await;
    let append = |content| MemoryFileWrite {
        append: true,
        ..write(content, None)
    };
    let (left, right) = tokio::join!(
        a.write_file_cas(id, path, append(b"a"), now),
        b.write_file_cas(id, path, append(b"b"), now),
    );
    left.unwrap();
    right.unwrap();
    let (bytes, _) = b.read_file(id, path).await.unwrap().unwrap();
    assert!(matches!(bytes.as_ref(), b"ab" | b"ba"));
    // A tombstone from an older release can still own files.
    let mut leftovers = Vec::new();
    for _ in 0..2 {
        let old = PublicId::new(IdKind::MemoryStore);
        let mut rec = a.get("memory_store", &id.encode()).await.unwrap().unwrap();
        rec.id = old.encode();
        rec.payload["id"] = json!(old);
        a.upsert(rec).await.unwrap();
        for path in ["notes/a.md", "notes/b.md"] {
            a.write_file_cas(old, path, write(b"old", None), now)
                .await
                .unwrap();
        }
        assert!(a.soft_delete("memory_store", &old.encode()).await.unwrap());
        leftovers.push(old);
    }
    assert_eq!(a.purge_deleted_stores().await.unwrap(), 4);
    assert_eq!(b.purge_deleted_stores().await.unwrap(), 0);
    for old in leftovers {
        assert!(b.list_files(old, None).await.unwrap().is_empty());
    }
    let too_large = MemoryFileWrite {
        content: Bytes::from(vec![0; MAX_MEMORY_FILE_BYTES]),
        ..append(b"")
    };
    assert_eq!(
        b.write_file_cas(id, path, too_large, now)
            .await
            .unwrap_err()
            .code,
        ErrorCode::RequestTooLarge
    );
    assert_eq!(a.read_file(id, path).await.unwrap().unwrap().0, bytes);

    let (third, fourth) = tokio::join!(
        a.write_file_cas(id, "notes_other/x.md", write(b"x", None), now),
        b.write_file_cas(id, "Notes%/y.md", write(b"y", None), now),
    );
    third.unwrap();
    fourth.unwrap();
    count(a, id, 3).await;
    for (prefix, expected) in [
        ("notes/", path),
        ("notes_", "notes_other/x.md"),
        ("Notes%", "Notes%/y.md"),
    ] {
        let entries = b.list_files(id, Some(prefix)).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, expected);
    }
    assert!(a.list_files(id, Some("NOTES")).await.unwrap().is_empty());
    for clash in ["notes", "notes/todo.md/child"] {
        assert_eq!(
            a.write_file_cas(id, clash, write(b"clash", None), now)
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotAFile
        );
    }

    let prior = b.get("memory_store", &id.encode()).await.unwrap().unwrap();
    let mut tx = a.begin_resource_write().await.unwrap();
    assert_eq!(tx.remove_memory_store(&prior, now).await.unwrap(), 3);
    drop(tx);
    count(a, id, 3).await;

    let mut protected = prior.clone();
    protected.payload["agent_access"] = "read".into();
    let mut tx = a.begin_resource_write().await.unwrap();
    tx.replace(&prior, &protected).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        b.write_file_cas(id, "late", write(b"x", None), now)
            .await
            .unwrap_err()
            .code,
        ErrorCode::FileReadOnly
    );

    let mut tx = a.begin_resource_write().await.unwrap();
    assert_eq!(tx.remove_memory_store(&protected, now).await.unwrap(), 3);
    let manager = MemoryFileWrite {
        force: true,
        agent_mount: None,
        ..write(b"late", None)
    };
    let (deleted, late) = tokio::join!(tx.commit(), b.write_file_cas(id, "late", manager, now));
    deleted.unwrap();
    assert_eq!(late.unwrap_err().code, ErrorCode::NotFound);
    assert!(b.get("memory_store", &id.encode()).await.unwrap().is_none());
    assert!(a.list_files(id, None).await.unwrap().is_empty());

    archive_rollback(a, b).await;
    artifact_rollback(a, b).await;
}

async fn archive_rollback(a: &Store, b: &Store) {
    let id = PublicId::new(IdKind::Skill);
    let rev = PublicId::new(IdKind::SkillRevision);
    let key = format!("skills/{id}/{rev}");
    let other = format!("skills/{}/{rev}", PublicId::new(IdKind::Skill));
    let skill = row("skill", &id.encode(), "active");
    let data = Bytes::from_static(b"revision");
    let mut tx = a.begin_resource_write().await.unwrap();
    tx.insert(&skill).await.unwrap();
    tx.insert_skill_archive(id, rev, data.clone(), Utc::now())
        .await
        .unwrap();
    drop(tx);
    assert!(b.get_blob(&key).await.unwrap().is_none());
    assert!(b.get("skill", &skill.id).await.unwrap().is_none());
    b.put_blob(&other, data.clone()).await.unwrap();
    let mut tx = a.begin_resource_write().await.unwrap();
    tx.insert(&skill).await.unwrap();
    tx.insert_skill_archive(id, rev, data.clone(), Utc::now())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = a.begin_resource_write().await.unwrap();
    assert_eq!(
        tx.insert_skill_archive(id, rev, Bytes::new(), Utc::now())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    drop(tx);
    assert_eq!(b.get_blob(&key).await.unwrap().unwrap().0, data);
    let mut tx = a.begin_resource_write().await.unwrap();
    tx.erase_secret_or_skill(&skill).await.unwrap();
    tx.commit().await.unwrap();
    assert!(b.get_blob(&key).await.unwrap().is_none());
    assert_eq!(b.get_blob(&other).await.unwrap().unwrap().0, data);
}

/// A dropped transaction must leave no report, file, count increment or
/// audit link. A retry can commit every item and extend the same chain.
async fn learning_publication(a: &Store, b: &Store, store: &MemoryStore) {
    use cobordum_domain::audit::{AuditCategory, AuditOutcome, AuditRecordInput};
    let now = Utc::now();
    let mut report = row("learning_cycle", "cycle", "completed");
    report.org_id = Some(store.org_id.encode());
    report.project_id = Some(store.project_id.encode());
    let lesson = "lessons/cycle/gen-1.md";
    let initial_tip = b.audit_tip().await.unwrap();
    for commit in [false, true] {
        let mut tx = a.begin_resource_write().await.unwrap();
        tx.insert(&report).await.unwrap();
        let digest = tx
            .stage_memory_file(store.id, lesson, write(b"verified", None), now)
            .await
            .unwrap();
        tx.stage_audit(AuditRecordInput {
            org_id: Some(store.org_id),
            project_id: Some(store.project_id),
            actor_id: None,
            category: AuditCategory::Agent,
            action: "learning.generation_completed".into(),
            resource_id: Some(report.id.clone()),
            outcome: AuditOutcome::Succeeded,
            trace_id: None,
            sandbox_zone: Some("recursive_learning".into()),
            details: json!({"generation":1}),
            occurred_at: now,
        })
        .await
        .unwrap();
        if commit {
            tx.commit().await.unwrap();
            assert_eq!(
                b.get(&report.kind, &report.id).await.unwrap(),
                Some(report.clone())
            );
            assert_eq!(
                b.read_file(store.id, lesson).await.unwrap().unwrap().1,
                digest
            );
            count(b, store.id, 1).await;
            let entries = AuditLogPort::list(b, Some(store.org_id), initial_tip.0, 10)
                .await
                .unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].prev_hash, initial_tip.1);
            assert_eq!(entries[0].resource_id.as_ref(), Some(&report.id));
            b.delete_file_cas(store.id, lesson, Some(&digest), now)
                .await
                .unwrap();
        } else {
            drop(tx);
            assert!(b.get(&report.kind, &report.id).await.unwrap().is_none());
            assert!(b.read_file(store.id, lesson).await.unwrap().is_none());
            assert_eq!(b.audit_tip().await.unwrap(), initial_tip);
            let owner = b
                .get("memory_store", &store.id.encode())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(owner.payload["file_count"], store.file_count);
        }
    }
}

/// A lost claim after staging a large tool result must leave no bytes or
/// metadata. A second client can publish the complete result exactly once.
async fn artifact_rollback(a: &Store, b: &Store) {
    let id = PublicId::new(IdKind::Artifact);
    let key = format!("artifacts/{id}");
    let art = row("artifact", &id.encode(), "active");
    let bytes = Bytes::from_static(b"\xfflarge output\x00");
    let mut stale = row("tool_call", "failed-commit", "running");
    a.upsert(stale.clone()).await.unwrap();
    let mut tx = a.begin_resource_write().await.unwrap();
    assert!(
        tx.insert_artifact_content(PublicId::new(IdKind::Agent), bytes.clone(), Utc::now())
            .await
            .is_err()
    );
    let digest = tx
        .insert_artifact_content(id, bytes.clone(), art.created_at)
        .await
        .unwrap();
    assert_eq!(digest, content_digest(&bytes));
    tx.insert(&art).await.unwrap();
    stale.payload["claim"] = 7.into();
    assert!(tx.replace(&stale, &stale).await.is_err());
    drop(tx);
    assert!(b.get_blob(&key).await.unwrap().is_none());
    assert!(b.get("artifact", &art.id).await.unwrap().is_none());

    let mut tx = b.begin_resource_write().await.unwrap();
    let prior = tx.lock("tool_call", &stale.id).await.unwrap().unwrap();
    tx.insert_artifact_content(id, bytes.clone(), art.created_at)
        .await
        .unwrap();
    tx.insert(&art).await.unwrap();
    let mut done = prior.clone();
    done.state = Some("completed".into());
    done.payload["artifact"] = json!(id);
    tx.replace(&prior, &done).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = a.begin_resource_write().await.unwrap();
    assert_eq!(
        tx.insert_artifact_content(id, Bytes::new(), art.created_at)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    drop(tx);
    assert_eq!(a.get_blob(&key).await.unwrap(), Some((bytes, digest)));
    assert_eq!(a.get("artifact", &art.id).await.unwrap(), Some(art));
    assert_eq!(a.get("tool_call", &prior.id).await.unwrap(), Some(done));
}
