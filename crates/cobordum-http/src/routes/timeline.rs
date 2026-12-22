//! Keyset pagination over the same log that drives live event streams.
use super::*;
use cobordum_domain::events::{EventPage, EventWindow, TurnWindow};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub(super) struct ListEventsQuery {
    after_sequence: Option<i64>,
    before_sequence: Option<i64>,
    limit: Option<usize>,
}
#[derive(Deserialize)]
pub(super) struct ListTurnsQuery {
    before_turn_sequence: Option<i64>,
    limit: Option<usize>,
}
#[derive(Deserialize)]
pub(super) struct TurnEventsQuery {
    before_sequence: Option<i64>,
    limit: Option<usize>,
}

fn check_scope(
    event: &AgentEvent,
    (org, project, agent): (PublicId, PublicId, PublicId),
) -> DomainResult<()> {
    if (event.org_id, event.project_id, event.agent_id) != (org, project, agent) {
        return Err(DomainError::internal("inconsistent agent event scope"));
    }
    Ok(())
}

pub(super) async fn list_agent_events(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    Query(q): Query<ListEventsQuery>,
) -> ApiResult<Response> {
    let (org, project, agent) = agent_path(path)?;
    let window = EventWindow::new(q.after_sequence, q.before_sequence, q.limit)?;
    let page = app
        .agent_runtime
        .event_page(&ctx, org, project, agent, None, window)
        .await?;
    // Serialize the compatibility alias by reference. An event may include
    // large tool results, so avoid constructing two additional JSON trees.
    #[derive(Serialize)]
    struct Events<'a> {
        #[serde(flatten)]
        page: &'a EventPage,
        events: &'a [AgentEvent],
    }
    Ok(Json(Events {
        page: &page,
        events: &page.data,
    })
    .into_response())
}

pub(super) async fn list_agent_turns(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String)>,
    Query(q): Query<ListTurnsQuery>,
) -> ApiResult<Json<Value>> {
    let ids @ (org, project, agent) = agent_path(path)?;
    app.agent_runtime
        .get_agent(&ctx, org, project, agent)
        .await?;
    let window = TurnWindow::new(q.before_turn_sequence, q.limit)?;
    let page = app.deps.events.page_turns(agent, window).await?;
    for turn in &page.data {
        for event in turn
            .opening_events
            .iter()
            .chain([&turn.latest_event, &turn.latest_semantic_event])
        {
            check_scope(event, ids)?;
        }
    }
    let summaries: Vec<_> = page
        .data
        .iter()
        .rev()
        .map(|t| {
            json!({
                "id": t.id,
                "turn_sequence": t.turn_sequence,
                "started_at": t.started_at,
                "ended_at": t.updated_at,
                "event_count": t.event_count,
            })
        })
        .collect();
    let mut result = json!(page);
    result["turns"] = Value::Array(summaries);
    Ok(Json(result))
}

pub(super) async fn list_turn_events(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((o, p, a, t)): Path<(String, String, String, String)>,
    Query(q): Query<TurnEventsQuery>,
) -> ApiResult<Response> {
    let (org, project, agent) = agent_path((o, p, a))?;
    let turn = PublicId::parse(IdKind::AgentTurn, &t)?;
    let window = EventWindow::new(None, Some(q.before_sequence.unwrap_or(0)), q.limit)?;
    let page = app
        .agent_runtime
        .event_page(&ctx, org, project, agent, Some(turn), window)
        .await?;
    #[derive(Serialize)]
    struct TurnEvents<'a> {
        data: &'a [AgentEvent],
        events: &'a [AgentEvent],
        next_before_sequence: Option<i64>,
    }
    Ok(Json(TurnEvents {
        data: &page.data,
        events: &page.data,
        next_before_sequence: page.next_before_sequence,
    })
    .into_response())
}
