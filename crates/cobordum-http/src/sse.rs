use crate::auth_extract::AuthPrincipal;
use crate::error::ApiResult;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use cobordum_app::Application;
use cobordum_domain::events::{AgentEvent, SseStreamEvent};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::Action;
use futures::stream::{self, StreamExt};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;

const REPLAY_PAGE_SIZE: usize = 500;

#[derive(Debug, Deserialize)]
pub struct StreamEventsQuery {
    #[serde(default)]
    pub after_sequence: Option<i64>,
    #[serde(default)]
    pub stream_deltas: Option<bool>,
}

struct SseGaugeGuard(Application);
impl Drop for SseGaugeGuard {
    fn drop(&mut self) {
        self.0.deps.metrics.dec_active_sse_streams();
    }
}

/// Paginates all durable events for `agent_id` strictly after `after_sequence` until a short page.
async fn list_events_paginated(
    app: &Application,
    agent_id: PublicId,
    after_sequence: i64,
) -> Result<Vec<AgentEvent>, cobordum_domain::error::DomainError> {
    let mut all = Vec::new();
    let mut cursor = after_sequence;
    loop {
        let page = app
            .deps
            .events
            .list_events(agent_id, cursor, REPLAY_PAGE_SIZE)
            .await?;
        if page.is_empty() {
            break;
        }
        let Some(last) = page.last() else {
            break;
        };
        if last.sequence <= cursor {
            break;
        }
        cursor = last.sequence;
        let len = page.len();
        all.extend(page);
        if len < REPLAY_PAGE_SIZE {
            break;
        }
    }
    Ok(all)
}

/// Race-free Cobordum SSE stream:
/// 1. Subscribes to live EventBus BEFORE reading replay events (zero missed events!).
/// 2. Paginates ALL durable replay events from `after_sequence` / `Last-Event-ID`.
/// 3. Tracks `last_replayed_seq` independently per `agent_id` (`BTreeMap<PublicId, i64>`) so
///    subagent sequences `1..N` are never dropped when the root agent has already advanced past `N`.
/// 4. Filters live events strictly to `aid` (or the root agent tree when streaming `root_agent_id`).
/// 5. Tracks active SSE streams accurately via RAII Prometheus gauge guard.
pub async fn stream_agent_events(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Query(query): Query<StreamEventsQuery>,
) -> ApiResult<Response> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let agent = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;

    let after_seq = query
        .after_sequence
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i64>().ok())
        })
        .unwrap_or(0);
    let include_deltas = query.stream_deltas.unwrap_or(false);
    let streaming_root = aid == agent.root_agent_id;

    // Subscribe FIRST: root streams subscribe on root_agent_id (receiving root + descendant fan-out),
    // while direct subagent streams subscribe on aid so sibling/root deltas never leak across streams!
    let sub_id = if streaming_root {
        agent.root_agent_id
    } else {
        aid
    };
    let live_rx = app.deps.event_bus.subscribe_agent_stream(sub_id).await?;
    let replay_events = list_events_paginated(&app, aid, after_seq).await?;

    let mut last_replayed_by_agent: BTreeMap<PublicId, i64> = BTreeMap::new();
    last_replayed_by_agent.insert(aid, after_seq);
    for ev in &replay_events {
        let entry = last_replayed_by_agent.entry(ev.agent_id).or_insert(0);
        if ev.sequence > *entry {
            *entry = ev.sequence;
        }
    }

    app.deps.metrics.inc_active_sse_streams();
    let guard = SseGaugeGuard(app);

    let replay_stream = stream::iter(replay_events.into_iter().map(|ev| {
        let sse_ev = SseStreamEvent::AgentEvent(ev);
        Ok::<Event, Infallible>(to_axum_sse_event(&sse_ev))
    }));

    let root_id = agent.root_agent_id;
    let live_stream = stream::unfold(
        (live_rx, last_replayed_by_agent, guard),
        move |(mut rx, mut seen_by_agent, guard)| async move {
            while let Some(ev) = rx.next().await {
                if !include_deltas && matches!(ev, SseStreamEvent::ModelOutputDelta(_)) {
                    continue;
                }
                match &ev {
                    SseStreamEvent::AgentEvent(ae) => {
                        if streaming_root {
                            if ae.root_agent_id != root_id {
                                continue;
                            }
                        } else if ae.agent_id != aid {
                            continue;
                        }
                        let last_seq = seen_by_agent.get(&ae.agent_id).copied().unwrap_or(0);
                        if ae.sequence <= last_seq {
                            continue;
                        }
                        seen_by_agent.insert(ae.agent_id, ae.sequence);
                    }
                    SseStreamEvent::ToolCallUpdate(u) => {
                        if streaming_root {
                            if u.root_agent_id != root_id {
                                continue;
                            }
                        } else if u.agent_id != aid {
                            continue;
                        }
                    }
                    SseStreamEvent::ModelOutputDelta(delta) => {
                        if !streaming_root && delta.agent_id != Some(aid) {
                            continue;
                        }
                    }
                    SseStreamEvent::Error { .. } => {}
                }
                let frame = Ok::<Event, Infallible>(to_axum_sse_event(&ev));
                return Some((frame, (rx, seen_by_agent, guard)));
            }
            None
        },
    );

    let combined = replay_stream.chain(live_stream);
    let mut resp = Sse::new(combined)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(10))
                .text("heartbeat"),
        )
        .into_response();
    let resp_headers = resp.headers_mut();
    // Standard RFC 9111 + proxy unbuffered-streaming headers (works with Envoy, Cilium, Traefik, ALB, Cloudflare, etc.)
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp_headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(resp)
}

fn to_axum_sse_event(ev: &SseStreamEvent) -> Event {
    let mut out = Event::default().event(ev.event_name());
    if let Some(id) = ev.sse_id() {
        out = out.id(id);
    }
    let data = match ev {
        SseStreamEvent::AgentEvent(a) => serde_json::to_string(a).unwrap_or_default(),
        SseStreamEvent::ToolCallUpdate(u) => serde_json::to_string(u).unwrap_or_default(),
        SseStreamEvent::ModelOutputDelta(d) => serde_json::to_string(d).unwrap_or_default(),
        SseStreamEvent::Error { code, error } => {
            serde_json::json!({"code": code, "error": error}).to_string()
        }
    };
    out.data(data)
}
