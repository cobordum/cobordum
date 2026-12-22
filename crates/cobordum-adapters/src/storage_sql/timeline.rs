//! Page the durable log in one read snapshot. In particular late tool results
//! update the summary of the original turn, without starting a new turn.
use super::*;
use cobordum_domain::events::{AgentTurn, EventPage, EventWindow, TurnPage, TurnWindow};

fn decode(payload: &str, agent: PublicId, turn: Option<PublicId>) -> DomainResult<AgentEvent> {
    let event: AgentEvent = serde_json::from_str(payload)
        .map_err(|e| DomainError::internal(format!("event deserialize error: {e}")))?;
    if event.agent_id != agent || turn.is_some_and(|id| event.turn_id != id) {
        return Err(DomainError::internal("inconsistent agent event identity"));
    }
    Ok(event)
}

pub(super) async fn events(
    backend: &SqlBackend,
    agent: PublicId,
    turn: Option<PublicId>,
    window: EventWindow,
) -> DomainResult<EventPage> {
    let aid = agent.encode();
    let tid = turn.map(PublicId::encode);
    // Existence and contents must see the same snapshot. A turn opening
    // between an empty SELECT and a separate EXISTS could otherwise yield
    // an empty success for a turn that never existed without events.
    // Unknown turns have no rows. The LEFT JOIN supplies one NULL for an
    // empty known page. Only the limited page is sorted by the outer query.
    macro_rules! page {
        ($predicate:literal, $direction:literal) => {
            concat!(
                "WITH page AS (
                    SELECT sequence, payload FROM agent_events WHERE agent_id=$1
                      AND (CAST($2 AS TEXT) IS NULL OR turn_id=$2)
                      AND ", $predicate, "
                    ORDER BY sequence ", $direction, " LIMIT $4
                 )
                 SELECT p.payload FROM (
                    SELECT 1 WHERE CAST($2 AS TEXT) IS NULL
                      OR EXISTS (SELECT 1 FROM page)
                      OR EXISTS (SELECT 1 FROM agent_events WHERE agent_id=$1 AND turn_id=$2)
                 ) AS known LEFT JOIN page p ON TRUE ORDER BY p.sequence ", $direction
            )
        };
    }
    let query = if window.older() {
        page!("(CAST($3 AS BIGINT)=0 OR sequence<$3)", "DESC")
    } else {
        page!("sequence>$3", "ASC")
    };
    macro_rules! read {
        ($pool:expr) => {
            sqlx::query_scalar::<_, Option<String>>(query)
                .bind(&aid)
                .bind(tid.as_deref())
                .bind(window.boundary())
                .bind(window.fetch_limit())
                .fetch_all($pool)
                .await
                .map_err(db_error)?
        };
    }
    let payloads = match backend {
        SqlBackend::Sqlite(p) => read!(p),
        SqlBackend::Postgres(p) => read!(p),
    };
    if payloads.is_empty() {
        return Err(DomainError::not_found("turn not found"));
    }
    let rows = payloads
        .into_iter()
        .flatten()
        .map(|s| decode(&s, agent, turn))
        .collect::<DomainResult<_>>()?;
    window.finish(rows, |e| e.sequence)
}

pub(super) const LATEST_CHECKPOINT: &str = "SELECT payload FROM agent_events
    WHERE agent_id=$1 AND event_kind='context_checkpoint'
    ORDER BY sequence DESC LIMIT 1";

/// A dedicated index finds the row, or its absence, without walking the log.
pub(super) async fn latest_checkpoint(
    backend: &SqlBackend,
    agent: PublicId,
) -> DomainResult<Option<AgentEvent>> {
    let payload: Option<String> = match backend {
        SqlBackend::Sqlite(p) => {
            sqlx::query_scalar(LATEST_CHECKPOINT)
                .bind(agent.encode())
                .fetch_optional(p)
                .await
        }
        SqlBackend::Postgres(p) => {
            sqlx::query_scalar(LATEST_CHECKPOINT)
                .bind(agent.encode())
                .fetch_optional(p)
                .await
        }
    }
    .map_err(db_error)?;
    payload.map(|p| decode(&p, agent, None)).transpose()
}

pub(super) async fn turns(
    backend: &SqlBackend,
    agent: PublicId,
    window: TurnWindow,
) -> DomainResult<TurnPage> {
    let aid = agent.encode();
    // Only the two metadata expressions differ by backend. Bind all caller
    // values. First select turn IDs, then aggregate just that page. No full
    // model transcripts have to be transferred to build the summaries.
    macro_rules! load {
        ($pool:expr, $ordinal:expr, $opening:expr) => {{
            let query = concat!(
        "WITH openings AS (
           SELECT turn_id,sequence,",$ordinal," AS turn_sequence FROM agent_events
           WHERE agent_id=$1 AND event_kind='agent_input' AND ",$opening,"
             AND (CAST($2 AS BIGINT)=0 OR ",$ordinal,"<$2)
         ), page AS (
           SELECT DISTINCT turn_sequence,turn_id FROM openings
           ORDER BY turn_sequence DESC,turn_id DESC LIMIT $3
         ), summaries AS (
           SELECT p.turn_id,p.turn_sequence,COUNT(*) AS event_count,
             MAX(e.sequence) AS latest,
             MAX(CASE WHEN e.event_kind<>'context_checkpoint' THEN e.sequence END) AS semantic
           FROM page p JOIN agent_events e ON e.agent_id=$1 AND e.turn_id=p.turn_id
           GROUP BY p.turn_id,p.turn_sequence
         )
         SELECT s.turn_sequence,s.event_count,initial.payload,recent.payload,meaning.payload
           FROM summaries s JOIN openings o ON o.turn_id=s.turn_id AND o.turn_sequence=s.turn_sequence
           JOIN agent_events initial ON initial.agent_id=$1 AND initial.sequence=o.sequence
           JOIN agent_events recent ON recent.agent_id=$1 AND recent.sequence=s.latest
           JOIN agent_events meaning ON meaning.agent_id=$1 AND meaning.sequence=s.semantic
           ORDER BY s.turn_sequence DESC,s.turn_id DESC,o.sequence ASC"
            );
            sqlx::query_as::<_, (i64, i64, String, String, String)>(query)
                .bind(&aid)
                .bind(window.boundary())
                .bind(window.fetch_limit())
                .fetch_all($pool)
                .await
                .map_err(db_error)?
        }};
    }
    let rows = match backend {
        SqlBackend::Sqlite(p) => load!(
            p,
            "json_extract(payload,'$.turn_sequence')",
            "json_extract(payload,'$.is_opening_event')=1"
        ),
        SqlBackend::Postgres(p) => load!(
            p,
            concat!("(", pg_json!("->>'turn_sequence'"), ")::bigint"),
            pg_json!("->>'is_opening_event'='true'")
        ),
    };
    let mut turns: Vec<AgentTurn> = Vec::new();
    for (number, count, opening, latest, semantic) in rows {
        let first = decode(&opening, agent, None)?;
        if !first.is_opening_event || first.turn_sequence != number {
            return Err(DomainError::internal("inconsistent opening event"));
        }
        if let Some(turn) = turns.last_mut().filter(|t| t.id == first.turn_id) {
            turn.opening_events.push(first);
            continue;
        }
        let last = decode(&latest, agent, Some(first.turn_id))?;
        let meaningful = decode(&semantic, agent, Some(first.turn_id))?;
        turns.push(AgentTurn {
            id: first.turn_id,
            agent_id: agent,
            turn_sequence: number,
            event_count: count,
            started_at: first.created_at,
            updated_at: last.created_at.max(first.created_at),
            opening_events: vec![first],
            latest_event: last,
            latest_semantic_event: meaningful,
        });
    }
    window.finish(turns)
}
