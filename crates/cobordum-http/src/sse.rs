use crate::auth_extract::AuthPrincipal;
use crate::error::ApiResult;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use cobordum_app::Application;
use cobordum_app::auth_org_service::CredentialRef;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{AgentEvent, MAX_AGENT_SEQUENCE, SseStreamEvent};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use futures::stream::{self, BoxStream, StreamExt};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;
use tokio::time::Instant;

const REPLAY_PAGE_SIZE: usize = 500;
/// How long a stream can continue after its access is withdrawn.
const ACCESS_CHECK_PERIOD: Duration = Duration::from_secs(10);
/// End the stream if access cannot be confirmed for this long.
const ACCESS_CHECK_GRACE: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
pub struct StreamEventsQuery {
    #[serde(default)]
    pub after_sequence: Option<i64>,
    #[serde(default)]
    pub stream_deltas: Option<bool>,
}

/// A stream only holds one page of durable history. Root subscriptions use
/// positions in the tree log, while direct subagent subscriptions use that
/// agent's own sequence. Payloads always retain the owner's local sequence.
struct AgentStream {
    app: Application,
    ctx: AuthContext,
    credential: CredentialRef,
    /// The last completed check, and the last attempt at one.
    confirmed: Instant,
    checked: Instant,
    org_id: PublicId,
    project_id: PublicId,
    agent_id: PublicId,
    tree: bool,
    include_deltas: bool,
    cursor: i64,
    seen: BTreeMap<PublicId, i64>,
    pending: std::vec::IntoIter<(i64, AgentEvent)>,
    more: bool,
    live: BoxStream<'static, SseStreamEvent>,
    refresh: tokio::time::Interval,
    closed: bool,
}

impl Drop for AgentStream {
    fn drop(&mut self) {
        self.app.deps.metrics.dec_active_sse_streams();
    }
}

impl AgentStream {
    fn in_scope(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        owner: PublicId,
        root: PublicId,
    ) -> bool {
        org_id == self.org_id
            && project_id == self.project_id
            && (if self.tree { root } else { owner }) == self.agent_id
    }

    /// Repeat the checks made when the stream was opened. A client that
    /// reconnects after a revocation gets the resulting status.
    async fn check_access(&mut self) -> DomainResult<()> {
        self.checked = Instant::now();
        let current = self
            .app
            .auth_org
            .reauthenticate(&self.ctx, &self.credential)
            .await;
        match current {
            Ok(ctx) => {
                if ctx
                    .require_project(self.org_id, self.project_id, Action::AgentRead)
                    .is_ok()
                {
                    self.confirmed = self.checked;
                } else {
                    self.closed = true;
                }
                Ok(())
            }
            Err(err) if err.code == ErrorCode::Unauthorized => {
                self.closed = true;
                Ok(())
            }
            // A database error is not a revocation. Try again next period.
            Err(err) if self.confirmed.elapsed() < ACCESS_CHECK_GRACE => {
                tracing::warn!(agent_id = %self.agent_id, %err, "could not recheck SSE access");
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn read_page(&mut self) -> DomainResult<()> {
        let events = &self.app.deps.events;
        let page = if self.tree {
            events
                .list_tree_events(self.agent_id, self.cursor, REPLAY_PAGE_SIZE)
                .await?
        } else {
            events
                .list_events(self.agent_id, self.cursor, REPLAY_PAGE_SIZE)
                .await?
                .into_iter()
                .map(|event| (event.sequence, event))
                .collect()
        };
        self.more = page.len() == REPLAY_PAGE_SIZE;
        self.pending = page.into_iter();
        Ok(())
    }

    async fn next_frame(&mut self) -> DomainResult<Option<Event>> {
        while !self.closed {
            // A long replay or a slow reader may not reach the timer below.
            if self.checked.elapsed() >= ACCESS_CHECK_PERIOD {
                self.check_access().await?;
                continue;
            }
            if let Some((position, event)) = self.pending.next() {
                if position <= self.cursor {
                    return Err(DomainError::internal("SSE replay cursor did not advance"));
                }
                self.cursor = position;
                if !self.in_scope(
                    event.org_id,
                    event.project_id,
                    event.agent_id,
                    event.root_agent_id,
                ) {
                    continue;
                }
                self.seen.insert(event.agent_id, event.sequence);
                return Ok(Some(to_axum_sse_event(
                    &SseStreamEvent::AgentEvent(event),
                    Some(position),
                )));
            }
            if self.more {
                self.read_page().await?;
                continue;
            }

            // A lost final notification has no later sequence gap to reveal
            // it. Poll SQL periodically even on otherwise quiet connections.
            let live = tokio::select! {
                _ = self.refresh.tick() => {
                    self.check_access().await?;
                    if self.closed {
                        break;
                    }
                    self.read_page().await?;
                    continue;
                }
                item = self.live.next() => match item {
                    Some(event) => event,
                    None => break,
                }
            };
            let mut id = None;
            match &live {
                SseStreamEvent::AgentEvent(event) => {
                    if !self.in_scope(
                        event.org_id,
                        event.project_id,
                        event.agent_id,
                        event.root_agent_id,
                    ) || self
                        .seen
                        .get(&event.agent_id)
                        .is_some_and(|seq| *seq >= event.sequence)
                    {
                        continue;
                    }
                    let position = if self.tree {
                        self.app
                            .deps
                            .events
                            .tree_cursor(self.agent_id, event.agent_id, event.sequence)
                            .await?
                    } else {
                        Some(event.sequence)
                    };
                    if let Some(position) = position {
                        if position <= self.cursor {
                            continue;
                        }
                        if position > self.cursor + 1 {
                            // A lagged broadcast receiver or out-of-order
                            // publication must not advance past unseen rows.
                            self.read_page().await?;
                            continue;
                        }
                        self.cursor = position;
                        self.seen.insert(event.agent_id, event.sequence);
                        id = Some(position);
                    }
                    // Bus-only updates cannot advance the durable cursor.
                }
                SseStreamEvent::ToolCallUpdate(update) => {
                    if !self.in_scope(
                        update.org_id,
                        update.project_id,
                        update.agent_id,
                        update.root_agent_id,
                    ) {
                        continue;
                    }
                }
                SseStreamEvent::ModelOutputDelta(delta) => {
                    if !self.include_deltas || (!self.tree && delta.agent_id != Some(self.agent_id))
                    {
                        continue;
                    }
                }
                SseStreamEvent::Error { .. } => self.closed = true,
            }
            return Ok(Some(to_axum_sse_event(&live, id)));
        }
        Ok(None)
    }
}

fn resume_cursor(headers: &HeaderMap, query: &StreamEventsQuery) -> DomainResult<i64> {
    let invalid =
        || DomainError::invalid_request("SSE cursor outside the supported sequence range");
    let last = headers
        .get("last-event-id")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .ok_or_else(invalid)
        })
        .transpose()?
        .unwrap_or(0);
    let after = query.after_sequence.unwrap_or(0);
    if !(0..=MAX_AGENT_SEQUENCE).contains(&last) || !(0..=MAX_AGENT_SEQUENCE).contains(&after) {
        return Err(invalid());
    }
    // Browser reconnects carry the original query and the latest event ID.
    Ok(after.max(last))
}

pub async fn stream_agent_events(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    axum::Extension(credential): axum::Extension<CredentialRef>,
    Path((org_id, project_id, agent_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Query(query): Query<StreamEventsQuery>,
    mut shutdown: Option<axum::Extension<crate::ServerShutdown>>,
) -> ApiResult<Response> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    let aid = PublicId::parse(IdKind::Agent, &agent_id)?;
    ctx.require_project(oid, pid, Action::AgentRead)?;
    let agent = app.agent_runtime.get_agent(&ctx, oid, pid, aid).await?;

    let cursor = resume_cursor(&headers, &query)?;
    // Subscribe before reading SQL so the handoff cannot lose a new append.
    let live = app.deps.event_bus.subscribe_agent_stream(aid).await?;
    let opened = Instant::now();
    let mut refresh = tokio::time::interval_at(opened + ACCESS_CHECK_PERIOD, ACCESS_CHECK_PERIOD);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    app.deps.metrics.inc_active_sse_streams();
    let mut source = AgentStream {
        app,
        ctx,
        credential,
        confirmed: opened,
        checked: opened,
        org_id: oid,
        project_id: pid,
        agent_id: aid,
        tree: aid == agent.root_agent_id,
        include_deltas: query.stream_deltas.unwrap_or(false),
        cursor,
        seen: BTreeMap::new(),
        pending: Vec::new().into_iter(),
        more: false,
        live,
        refresh,
        closed: false,
    };
    source.read_page().await?;
    let combined = stream::unfold(source, |mut source| async move {
        let event = match source.next_frame().await {
            Ok(event) => event?,
            Err(err) => {
                tracing::warn!(agent_id = %source.agent_id, %err, "SSE replay failed");
                source.closed = true;
                to_axum_sse_event(
                    &SseStreamEvent::Error {
                        code: "service_unavailable".into(),
                        error: "Unable to replay events. Reconnect from the last event ID.".into(),
                    },
                    None,
                )
            }
        };
        Some((Ok::<Event, Infallible>(event), source))
    });
    // Let EventSource reconnect with its most recent durable cursor. The
    // heartbeat would otherwise keep Axum draining this response forever.
    let combined =
        combined.take_until(async move { crate::wait_for_shutdown(&mut shutdown).await });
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

fn to_axum_sse_event(ev: &SseStreamEvent, id: Option<i64>) -> Event {
    let mut out = Event::default().event(ev.event_name());
    if let Some(id) = id {
        out = out.id(id.to_string());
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
