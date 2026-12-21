use crate::auth_extract::AuthPrincipal;
use crate::error::ApiResult;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use cobordum_app::Application;
use cobordum_domain::events::SseStreamEvent;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::Action;
use futures::stream::{self, StreamExt};
use serde::Deserialize;
use std::convert::Infallible;
use std::time::Duration;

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

/// Race-free Cobordum SSE stream:
/// 1. Subscribes to live EventBus BEFORE reading replay events (zero missed events!).
/// 2. Replays durable events from `after_sequence` / `Last-Event-ID`.
/// 3. Deduplicates live durable events with sequence <= `last_replayed_seq`.
/// 4. Tracks active SSE streams accurately via RAII Prometheus gauge guard.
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

    // Subscribe FIRST on root_agent_id (matches ModelOutputDelta & ToolCallUpdate fan-out)
    // so events committed during replay are buffered instead of dropped!
    let live_rx = app
        .deps
        .event_bus
        .subscribe_agent_stream(agent.root_agent_id)
        .await?;
    let replay_events = app.deps.events.list_events(aid, after_seq, 500).await?;
    let last_replayed_seq = replay_events.last().map_or(after_seq, |e| e.sequence);

    app.deps.metrics.inc_active_sse_streams();
    let guard = SseGaugeGuard(app);

    let replay_stream = stream::iter(replay_events.into_iter().map(|ev| {
        let sse_ev = SseStreamEvent::AgentEvent(ev);
        Ok::<Event, Infallible>(to_axum_sse_event(&sse_ev))
    }));

    let live_stream = live_rx.filter_map(move |ev| {
        let _keep_guard = &guard;
        async move {
            if !include_deltas && matches!(ev, SseStreamEvent::ModelOutputDelta(_)) {
                return None;
            }
            if let SseStreamEvent::AgentEvent(ref ae) = ev
                && ae.sequence <= last_replayed_seq
            {
                return None;
            }
            Some(Ok(to_axum_sse_event(&ev)))
        }
    });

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
