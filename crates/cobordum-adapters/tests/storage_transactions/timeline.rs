use super::*;
use cobordum_domain::events::{EventWindow, TurnWindow};
use cobordum_domain::execution::ToolCallOutcome;

fn more(input: &AgentEvent) -> AgentEvent {
    AgentEvent {
        id: PublicId::new(IdKind::AgentEvent),
        sequence: 0,
        ..input.clone()
    }
}

pub(super) async fn run(a: &Store, b: &Store) {
    let agent = PublicId::new(IdKind::Agent);
    let mut first = event(agent, agent);
    a.append_sequenced_event(&mut first).await.unwrap();
    let mut second = more(&first);
    b.append_sequenced_event(&mut second).await.unwrap();

    let mut control = AgentEvent {
        turn_id: PublicId::new(IdKind::AgentTurn),
        is_opening_event: false,
        ..more(&first)
    };
    a.append_sequenced_event(&mut control).await.unwrap();
    let mut next = AgentEvent {
        turn_id: PublicId::new(IdKind::AgentTurn),
        turn_sequence: 2,
        ..more(&first)
    };
    b.append_sequenced_event(&mut next).await.unwrap();

    let mut checkpoint = AgentEvent {
        is_opening_event: false,
        event_kind: AgentEventKind::ContextCheckpoint,
        payload: AgentEventPayload::ContextCheckpoint {
            context_checkpoint_id: PublicId::new(IdKind::ContextCheckpoint),
            summarized_through_event_sequence: next.sequence,
            summary: "summary".into(),
        },
        ..more(&next)
    };
    b.append_sequenced_event(&mut checkpoint).await.unwrap();
    let latest = a
        .page_turns(agent, TurnWindow::new(Some(0), Some(1)).unwrap())
        .await
        .unwrap();
    assert_eq!(latest.data.len(), 1);
    let summary = &latest.data[0];
    assert_eq!(summary.latest_event, checkpoint);
    assert_eq!(summary.latest_semantic_event, next);
    assert_eq!(summary.event_count, 2);
    assert_eq!(latest.next_before_turn_sequence, Some(2));

    // An input on a later turn does not change the original result's owner.
    let mut late = AgentEvent {
        is_opening_event: false,
        event_kind: AgentEventKind::ToolResult,
        payload: AgentEventPayload::ToolResult {
            tool_call_id: PublicId::new(IdKind::ToolCall),
            outcome: ToolCallOutcome::Succeeded,
            content_blocks: vec![],
        },
        ..more(&first)
    };
    b.append_sequenced_event(&mut late).await.unwrap();
    let old = a
        .page_turns(
            agent,
            TurnWindow::new(latest.next_before_turn_sequence, Some(1)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old.data.len(), 1);
    assert_eq!(old.data[0].opening_events, [first.clone(), second.clone()]);
    assert_eq!(old.data[0].latest_semantic_event, late);
    assert_eq!(old.data[0].event_count, 3);
    assert_eq!(old.next_before_turn_sequence, None);

    let page = b
        .page_events(
            agent,
            Some(first.turn_id),
            EventWindow::new(Some(late.sequence), Some(0), Some(2)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.data, [second.clone(), late.clone()]);
    assert_eq!(page.next_before_sequence, Some(2));
    assert_eq!(page.next_after_sequence, 6);
    let page = a
        .page_events(
            agent,
            Some(first.turn_id),
            EventWindow::new(None, page.next_before_sequence, Some(2)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.data, [first.clone()]);
    assert!(!page.has_more);
    let earlier = EventWindow::new(None, Some(1), None).unwrap();
    let empty = a
        .page_events(agent, Some(first.turn_id), earlier)
        .await
        .unwrap();
    assert!(empty.data.is_empty());
    assert_eq!(empty.next_after_sequence, 1);
    let missing = a
        .page_events(agent, Some(PublicId::new(IdKind::AgentTurn)), earlier)
        .await
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);

    let first_page = a
        .page_events(
            agent,
            None,
            EventWindow::new(Some(1), None, Some(2)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_page.data, [second, control]);
    assert!(first_page.has_more);
    let last_page = b
        .page_events(
            agent,
            None,
            EventWindow::new(Some(first_page.next_after_sequence), None, Some(3)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(last_page.data, [next, checkpoint, late]);
    assert!(!last_page.has_more);
}

pub(super) async fn limits(a: &Store, b: &Store) {
    use cobordum_domain::events::MAX_AGENT_SEQUENCE;
    let agent = PublicId::new(IdKind::Agent);
    let mut entry = event(agent, agent);
    for (number, turn) in [
        (0, 1),
        (MAX_AGENT_SEQUENCE + 1, 1),
        (1, 0),
        (1, MAX_AGENT_SEQUENCE + 1),
    ] {
        entry.sequence = number;
        entry.turn_sequence = turn;
        assert!(a.append_event(&entry).await.is_err());
    }
    assert_eq!(b.next_sequence(agent).await.unwrap(), 1);
    entry.sequence = MAX_AGENT_SEQUENCE - 1;
    entry.turn_sequence = MAX_AGENT_SEQUENCE;
    a.append_event(&entry).await.unwrap();
    assert_eq!(b.next_sequence(agent).await.unwrap(), MAX_AGENT_SEQUENCE);
    b.append_sequenced_event(&mut more(&entry)).await.unwrap();
    assert_eq!(
        a.next_sequence(agent).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        a.append_sequenced_event(&mut more(&entry))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        b.list_events(agent, MAX_AGENT_SEQUENCE - 1, 2)
            .await
            .unwrap()[0]
            .sequence,
        MAX_AGENT_SEQUENCE
    );
    assert!(
        a.list_events(agent, MAX_AGENT_SEQUENCE, 1)
            .await
            .unwrap()
            .is_empty()
    );
}

pub(super) async fn migration(a: &Store, b: &Store, url: &str) {
    // Even two first imports with different sequence numbers must agree
    // about which tree owns this agent.
    let owner = PublicId::new(IdKind::Agent);
    let mut left = event(PublicId::new(IdKind::Agent), owner);
    let mut right = event(PublicId::new(IdKind::Agent), owner);
    left.sequence = 5;
    right.sequence = 9;
    let (one, two) = tokio::join!(a.append_event(&left), b.append_event(&right));
    assert_ne!(one.is_ok(), two.is_ok());
    assert_eq!(a.list_events(owner, 0, 10).await.unwrap().len(), 1);

    let root = PublicId::new(IdKind::Agent);
    let child = PublicId::new(IdKind::Agent);
    let mut first = event(root, root);
    let mut second = event(root, child);
    let now = Utc::now();
    first.created_at = now + Duration::seconds(10);
    second.created_at = now;
    a.append_sequenced_event(&mut first).await.unwrap();
    b.append_sequenced_event(&mut second).await.unwrap();
    let prefix = a.list_tree_events(root, 0, 10).await.unwrap();

    // An indexed owner cannot switch roots, even if its entire missing
    // suffix agrees about the new root.
    let alternate = PublicId::new(IdKind::Agent);
    let mut invalid = more(&second);
    invalid.sequence = 2;
    invalid.root_agent_id = alternate;
    invalid.parent_agent_id = Some(alternate);
    reject_legacy(a, b, url, &invalid, "changed root").await;
    assert_eq!(a.list_tree_events(root, 0, 10).await.unwrap(), prefix);

    // A legacy writer commits suffixes without assigning tree positions.
    // The root's clock went backwards. Its earlier high watermark wins.
    let mut third = more(&second);
    third.sequence = 2;
    third.created_at = now + Duration::seconds(1);
    let mut fourth = more(&first);
    fourth.sequence = 5;
    fourth.created_at = now - Duration::seconds(1);
    let mut fifth = more(&fourth);
    fifth.sequence = 6;
    fifth.created_at = now - Duration::seconds(2);
    for legacy in [&fifth, &fourth, &third] {
        insert_legacy(a, url, legacy).await;
    }
    let fresh = PublicId::new(IdKind::Agent);
    let mut other = event(fresh, fresh);
    other.sequence = 5;
    insert_legacy(a, url, &other).await;
    // A wholly unindexed owner must also have one root. None of the
    // recoverable rows on either tree may commit if a check fails.
    let mut tail = more(&other);
    tail.sequence = 6;
    tail.root_agent_id = alternate;
    tail.parent_agent_id = Some(alternate);
    reject_legacy(a, b, url, &tail, "changed root").await;
    tail.root_agent_id = fresh;
    tail.parent_agent_id = None;
    for turn in [0, cobordum_domain::events::MAX_AGENT_SEQUENCE + 1] {
        tail.turn_sequence = turn;
        reject_legacy(a, b, url, &tail, "turn sequence").await;
    }
    assert_eq!(a.tree_cursor(fresh, fresh, 5).await.unwrap(), None);
    assert_eq!(a.tree_cursor(root, child, 2).await.unwrap(), None);
    let startup = Store::connect(url).await.unwrap();
    assert_eq!(startup.list_tree_events(root, 0, 10).await.unwrap(), prefix);
    let mut import = more(&first);
    import.sequence = 9;
    for err in [
        a.append_event(&import).await.unwrap_err(),
        b.append_sequenced_event(&mut more(&first))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(err.code, ErrorCode::Conflict);
        assert!(err.message.contains("cobordum migrate"));
    }
    assert_eq!(b.next_sequence(root).await.unwrap(), 7);

    let (one, two) = tokio::join!(a.migrate(), Store::migrate_database(url));
    one.unwrap();
    two.unwrap();
    assert_eq!(
        b.list_tree_events(fresh, 0, 2).await.unwrap(),
        vec![(1, other)]
    );
    assert_eq!(b.list_tree_events(root, 0, 2).await.unwrap(), prefix);
    assert_eq!(a.tree_cursor(root, child, 1).await.unwrap(), Some(2));
    assert_eq!(
        b.list_tree_events(root, 2, 10).await.unwrap(),
        vec![(3, third), (4, fourth), (5, fifth)]
    );
    let mut next = more(&first);
    assert_eq!(b.append_sequenced_event(&mut next).await.unwrap(), 7);
    assert_eq!(a.tree_cursor(root, root, 7).await.unwrap(), Some(6));

    // Imports can jump forward but cannot retroactively fill a gap.
    b.append_event(&import).await.unwrap();
    let mut skipped = more(&first);
    skipped.sequence = 8;
    assert_eq!(
        a.append_event(&skipped).await.unwrap_err().code,
        ErrorCode::Conflict
    );

    failed_migration(a, b, url, &second, &skipped).await;
}

async fn reject_legacy(a: &Store, b: &Store, url: &str, bad: &AgentEvent, expected: &str) {
    insert_legacy(a, url, bad).await;
    let err = b.migrate().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(err.message.contains(expected), "{err}");
    assert_eq!(
        a.tree_cursor(bad.root_agent_id, bad.agent_id, bad.sequence)
            .await
            .unwrap(),
        None
    );

    // Remove only this test fixture so the remaining cases can run.
    macro_rules! remove {
        () => {
            sqlx::query("DELETE FROM agent_events WHERE agent_id=$1 AND sequence=$2")
                .bind(bad.agent_id.encode())
                .bind(bad.sequence)
        };
    }
    if let Some(pg) = a.pg_pool() {
        remove!().execute(pg).await.unwrap();
    } else {
        let sqlite = sqlx::SqlitePool::connect(url).await.unwrap();
        remove!().execute(&sqlite).await.unwrap();
        sqlite.close().await;
    }
}

async fn failed_migration(
    a: &Store,
    b: &Store,
    url: &str,
    second: &AgentEvent,
    skipped: &AgentEvent,
) {
    let root = skipped.root_agent_id;
    let child = second.agent_id;
    // Construct an almost-exhausted stream in this isolated test schema.
    // Two missing rows together exceed the remaining capacity. Roll back
    // both the first row and a recoverable suffix on another root.
    let other = PublicId::new(IdKind::Agent);
    let mut exhausted = event(other, other);
    a.append_sequenced_event(&mut exhausted).await.unwrap();
    const SET_TIP: &str = "UPDATE agent_event_stream SET tree_position=$1 WHERE root_agent_id=$2";
    let tip = cobordum_domain::events::MAX_AGENT_SEQUENCE - 1;
    if let Some(pg) = a.pg_pool() {
        sqlx::query(SET_TIP)
            .bind(tip)
            .bind(other.encode())
            .execute(pg)
            .await
            .unwrap();
    } else {
        let sqlite = sqlx::SqlitePool::connect(url).await.unwrap();
        sqlx::query(SET_TIP)
            .bind(tip)
            .bind(other.encode())
            .execute(&sqlite)
            .await
            .unwrap();
        sqlite.close().await;
    }
    for sequence in [2, 3] {
        let mut tail = more(&exhausted);
        tail.sequence = sequence;
        insert_legacy(a, url, &tail).await;
    }
    let mut tail = more(second);
    tail.sequence = 3;
    insert_legacy(a, url, &tail).await;
    let err = b.migrate().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(err.message.contains("exhausted"));
    assert_eq!(a.tree_cursor(other, other, 1).await.unwrap(), Some(tip));
    assert!(a.list_tree_events(other, tip, 10).await.unwrap().is_empty());
    assert_eq!(a.tree_cursor(root, child, 3).await.unwrap(), None);

    // An earlier legacy event cannot be appended after an issued cursor
    // belonging to a later event of that same owner.
    insert_legacy(a, url, skipped).await;
    let err = Store::migrate_database(url).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(err.message.contains("interior gap"));
    assert_eq!(a.tree_cursor(root, root, 8).await.unwrap(), None);
    assert_eq!(a.tree_cursor(root, root, 9).await.unwrap(), Some(7));
    assert_eq!(a.tree_cursor(root, child, 3).await.unwrap(), None);
}
