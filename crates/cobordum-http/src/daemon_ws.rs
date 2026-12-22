use crate::auth_extract::{AuthPrincipal, DaemonTokenId};
use crate::error::ApiResult;
use async_trait::async_trait;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, State, WebSocketUpgrade};
use axum::response::IntoResponse;
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::{
    KIND_PROCESS, KIND_PROCESS_ACTION, KIND_TOOL_CALL, ToolCallRecord,
};
use cobordum_app::platform_service::{DaemonUpdate, KIND_DAEMON_RUNTIME};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{SseStreamEvent, ToolCallUpdateEvent};
use cobordum_domain::execution::{ToolCallOutcome, ToolCallState};
use cobordum_domain::machine::{
    DAEMON_HEARTBEAT_MS, DAEMON_LEASE_SECONDS, DAEMON_MAX_MESSAGE_BYTES, DaemonWsMessage,
    ProcessRecord, ProcessState,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::AuthContext;
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::machine_provider::DaemonDispatchPort;
use cobordum_ports::storage::StoredResource;
use dashmap::DashMap;
use futures::StreamExt;
use serde_json::json;
use std::sync::{Arc, OnceLock};
use tokio::sync::mpsc;

pub const KIND_DAEMON_SKILL_INSTALL: &str = "daemon_skill_install";
const RELAY_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// How many relay polls pass between two checks of an idle session.
const POLLS_PER_SESSION_CHECK: u32 = 5;
const MAX_PROCESS_OUTPUT_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// In-process real-time hub tracking active Machine Daemon WebSocket sessions so control-plane
/// commands (`ProcessOffer`, `ProcessTerminate`, `ActionOffer`, `SkillOffer`, `ToolCallOffer`,
/// `ToolCallCancel`) can be pushed immediately to connected daemons and multiplexed with incoming
/// socket frames via `tokio::select!`.
#[derive(Debug, Default)]
pub struct DaemonWsHub {
    by_runtime: DashMap<PublicId, mpsc::Sender<DaemonWsMessage>>,
    by_machine: DashMap<PublicId, PublicId>,
}

static GLOBAL_DAEMON_WS_HUB: OnceLock<DaemonWsHub> = OnceLock::new();

pub fn global_daemon_ws_hub() -> &'static DaemonWsHub {
    GLOBAL_DAEMON_WS_HUB.get_or_init(DaemonWsHub::default)
}

/// `DaemonDispatchPort` bridge delegating real-time control-plane dispatch to `global_daemon_ws_hub()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct GlobalDaemonWsDispatch;

#[async_trait]
impl DaemonDispatchPort for GlobalDaemonWsDispatch {
    async fn dispatch_message(
        &self,
        machine_id: PublicId,
        runtime_id: PublicId,
        msg: DaemonWsMessage,
    ) -> DomainResult<()> {
        let hub = global_daemon_ws_hub();
        if hub.active_runtime_for_machine(machine_id) != Some(runtime_id) {
            return Err(DomainError::new(
                ErrorCode::DaemonRuntimeUnregistered,
                "no active socket for the requested machine runtime",
            ));
        }
        hub.send_to_runtime(runtime_id, msg)
    }
}

impl DaemonWsHub {
    pub fn register(
        &self,
        runtime_id: PublicId,
        machine_id: PublicId,
        tx: mpsc::Sender<DaemonWsMessage>,
    ) {
        self.by_runtime.insert(runtime_id, tx);
        self.by_machine.insert(machine_id, runtime_id);
    }

    /// Unregisters `runtime_id`. Returns `true` ONLY if `runtime_id` was still the active
    /// registered runtime for `machine_id` (preventing stale disconnects from clobbering a newer
    /// reconnected runtime).
    pub fn unregister(&self, runtime_id: PublicId, machine_id: PublicId) -> bool {
        self.by_runtime.remove(&runtime_id);
        self.by_machine
            .remove_if(&machine_id, |_, active_rt| *active_rt == runtime_id)
            .is_some()
    }

    pub fn send_to_runtime(&self, runtime_id: PublicId, msg: DaemonWsMessage) -> DomainResult<()> {
        let tx = self.by_runtime.get(&runtime_id).ok_or_else(|| {
            DomainError::new(
                ErrorCode::DaemonRuntimeUnregistered,
                "daemon runtime websocket is not connected",
            )
        })?;
        let encoded = serde_json::to_vec(&msg).map_err(|e| DomainError::internal(e.to_string()))?;
        if encoded.len() > DAEMON_MAX_MESSAGE_BYTES {
            return Err(DomainError::new(
                ErrorCode::RequestTooLarge,
                "daemon message exceeds 1 MiB",
            ));
        }
        tx.try_send(msg).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => DomainError::new(
                ErrorCode::ServiceUnavailable,
                "daemon runtime websocket queue full",
            ),
            mpsc::error::TrySendError::Closed(_) => DomainError::new(
                ErrorCode::DaemonRuntimeUnregistered,
                "daemon runtime websocket channel closed",
            ),
        })
    }

    pub fn send_to_machine(&self, machine_id: PublicId, msg: DaemonWsMessage) -> DomainResult<()> {
        let runtime_id = self
            .by_machine
            .get(&machine_id)
            .map(|r| *r)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::DaemonRuntimeUnregistered,
                    "no active daemon websocket connected for machine",
                )
            })?;
        self.send_to_runtime(runtime_id, msg)
    }

    pub fn active_runtime_for_machine(&self, machine_id: PublicId) -> Option<PublicId> {
        self.by_machine.get(&machine_id).map(|r| *r)
    }

    pub fn is_machine_connected(&self, machine_id: PublicId) -> bool {
        self.by_machine
            .get(&machine_id)
            .is_some_and(|rt| self.by_runtime.contains_key(&*rt))
    }

    pub fn is_runtime_connected(&self, runtime_id: PublicId) -> bool {
        self.by_runtime.contains_key(&runtime_id)
    }

    pub fn connected_runtimes(&self) -> Vec<PublicId> {
        self.by_runtime.iter().map(|e| *e.key()).collect()
    }
}

/// Outbound Machine Daemon WebSocket endpoint (`GET /api/v1/daemon/runtimes/{runtimeID}/socket`).
/// Verifies runtime ownership (`parent_id == ctx.principal_id`), rejects ended runtimes, attaches
/// `GlobalDaemonWsDispatch`, and multiplexes inbound & outbound `DaemonWsMessage` frames via `tokio::select!`.
pub async fn daemon_runtime_socket(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    DaemonTokenId(token_id): DaemonTokenId,
    Path(runtime_id): Path<String>,
    shutdown: Option<axum::Extension<crate::ServerShutdown>>,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let rt_id = PublicId::parse(IdKind::DaemonRuntime, &runtime_id)?;
    let rec = app.platform.daemon_session(&ctx, rt_id, &token_id).await?;
    app.platform
        .require_active_daemon_runtime(ctx.principal_id, rt_id)
        .await?;
    if rec.state.as_deref() != Some("online") || rec.payload["socket_connected"] == true {
        return Err(DomainError::conflict("runtime unavailable or already connected").into());
    }
    app.agent_runtime
        .attach_daemon_dispatch(Arc::new(GlobalDaemonWsDispatch))
        .await;
    Ok(ws
        .max_message_size(DAEMON_MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_daemon_socket(app, ctx, rt_id, socket, shutdown)))
}

/// Send what other processes stored for this session. False closes the socket.
async fn forward_relayed_messages(
    app: &Application,
    machine_id: PublicId,
    runtime_id: PublicId,
    socket: &mut WebSocket,
) -> bool {
    loop {
        match app
            .agent_runtime
            .claim_daemon_message(machine_id, runtime_id)
            .await
        {
            Ok(Some(msg)) => {
                if !send_ws_message(socket, &msg).await {
                    return false;
                }
            }
            Ok(None) => return true,
            Err(err) => {
                tracing::warn!(%runtime_id, code = ?err.code, "relayed daemon message unavailable");
                return true;
            }
        }
    }
}

async fn send_ws_message(socket: &mut WebSocket, msg: &DaemonWsMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(raw) if raw.len() <= DAEMON_MAX_MESSAGE_BYTES => matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(15),
                socket.send(Message::Text(raw.into()))
            )
            .await,
            Ok(Ok(()))
        ),
        Ok(_) => false,
        Err(err) => {
            tracing::error!(error = %err, "failed to serialize DaemonWsMessage");
            false
        }
    }
}

fn ws_error_msg(
    err: &DomainError,
    process_id: Option<PublicId>,
    process_action_id: Option<PublicId>,
) -> DaemonWsMessage {
    DaemonWsMessage::Error {
        error_code: Some(format!("{:?}", err.code)),
        error: err.message.clone(),
        process_id,
        process_action_id,
    }
}

/// Strictly loads and parses a `ProcessRecord` and verifies it belongs to `machine_id`.
async fn load_owned_process(
    app: &Application,
    machine_id: PublicId,
    pointer: &StoredResource,
    process_id: PublicId,
) -> DomainResult<(StoredResource, ProcessRecord)> {
    let rec = app
        .deps
        .resources
        .get(KIND_PROCESS, &process_id.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("process not found"))?;
    let proc: ProcessRecord = serde_json::from_value(rec.payload.clone())
        .map_err(|_| DomainError::validation("corrupt process record"))?;
    if process_id.kind() != IdKind::Process
        || proc.id != process_id
        || rec.org_id.as_ref() != Some(&proc.org_id.encode())
        || rec.org_id != pointer.org_id
        || rec.project_id.as_ref() != Some(&proc.project_id.encode())
        || rec.state.as_deref() != Some(process_state_str(proc.state))
        || rec
            .payload
            .get("runtime_id")
            .is_some_and(|id| id != &pointer.payload["active_runtime_id"])
        || proc.machine_id != machine_id
    {
        return Err(DomainError::forbidden("process belongs to another machine"));
    }
    Ok((rec, proc))
}

/// Strictly loads a `ToolCallRecord` and verifies it matches `proc`'s tenant/agent scope,
/// any bound `tool_call_id` on `proc_rec`, and has not already reached a terminal state.
async fn load_owned_non_terminal_tool_call(
    app: &Application,
    proc_rec: &StoredResource,
    proc: &ProcessRecord,
    tc_id: PublicId,
) -> DomainResult<(StoredResource, ToolCallRecord)> {
    if tc_id.kind() != IdKind::ToolCall || proc_rec.payload["tool_call_id"] != tc_id.encode() {
        return Err(DomainError::forbidden(
            "tool_call_id does not match process binding",
        ));
    }
    let tc_rec = app
        .deps
        .resources
        .get(KIND_TOOL_CALL, &tc_id.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("tool call not found"))?;
    let tc: ToolCallRecord = serde_json::from_value(tc_rec.payload.clone())
        .map_err(|_| DomainError::validation("corrupt tool call record"))?;
    if tc.id != tc_id
        || tc_rec.org_id != proc_rec.org_id
        || tc_rec.project_id != proc_rec.project_id
        || tc_rec.parent_id.as_ref() != Some(&tc.agent_id.encode())
        || tc.org_id != proc.org_id
        || tc.project_id != proc.project_id
        || tc.agent_id != proc.agent_id
    {
        return Err(DomainError::forbidden(
            "tool call belongs to another tenant or agent",
        ));
    }
    if tc.state != ToolCallState::Running || tc_rec.state.as_deref() != Some("running") {
        return Err(DomainError::new(
            ErrorCode::ToolCallAlreadyCompleted,
            "tool call is not running",
        ));
    }
    Ok((tc_rec, tc))
}

/// Claim a unique socket after a successful upgrade, also across API replicas.
async fn claim_socket(
    app: &Application,
    machine_id: PublicId,
    runtime_id: PublicId,
) -> DomainResult<()> {
    let pointer = app
        .platform
        .require_active_daemon_runtime(machine_id, runtime_id)
        .await?;
    let session = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &runtime_id.encode())
        .await?
        .filter(|r| {
            r.parent_id.as_ref() == Some(&machine_id.encode())
                && r.state.as_deref() == Some("online")
                && r.payload["socket_connected"] != true
        })
        .ok_or_else(|| DomainError::conflict("runtime unavailable or already connected"))?;
    let mut next = session.clone();
    next.payload["socket_connected"] = serde_json::json!(true);
    if !app
        .deps
        .resources
        .compare_and_write(vec![
            (Some(pointer.clone()), pointer),
            (Some(session), next),
        ])
        .await?
    {
        return Err(DomainError::conflict("daemon socket claim changed"));
    }
    Ok(())
}

async fn handle_daemon_socket(
    app: Application,
    ctx: AuthContext,
    runtime_id: PublicId,
    mut socket: WebSocket,
    mut shutdown: Option<axum::Extension<crate::ServerShutdown>>,
) {
    let machine_id = ctx.principal_id;
    if let Err(err) = claim_socket(&app, machine_id, runtime_id).await {
        tracing::warn!(%runtime_id, error = %err, "daemon socket claim failed");
        return;
    }
    let hub = global_daemon_ws_hub();
    let (out_tx, mut out_rx) = mpsc::channel::<DaemonWsMessage>(64);
    hub.register(runtime_id, machine_id, out_tx);

    tracing::info!(
        runtime_id = %runtime_id,
        machine_id = %machine_id,
        "daemon websocket connected"
    );
    app.deps.metrics.inc_active_daemon_sockets();

    let mut explicitly_ended = false;
    let mut wakeups = match app.deps.event_bus.subscribe_control().await {
        Ok(stream) => stream,
        Err(err) => {
            tracing::warn!(%runtime_id, error = %err, "daemon wakeups unavailable, polling instead");
            Box::pin(futures::stream::pending())
        }
    };

    // Recovers a lost wakeup well within the time that a sender waits.
    let mut relay_poll = tokio::time::interval(RELAY_POLL_INTERVAL);
    relay_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // A peer that vanished never closes its connection.
    let lease = std::time::Duration::from_secs(DAEMON_LEASE_SECONDS.unsigned_abs());
    let mut last_received = tokio::time::Instant::now();
    let mut polls = 0u32;

    loop {
        tokio::select! {
            _ = crate::wait_for_shutdown(&mut shutdown) => break,
            _ = relay_poll.tick() => {
                polls = polls.wrapping_add(1);
                if last_received.elapsed() > lease {
                    tracing::info!(%runtime_id, "closing silent daemon websocket");
                    break;
                }
                if polls.is_multiple_of(POLLS_PER_SESSION_CHECK)
                    && app
                        .platform
                        .require_active_daemon_runtime(machine_id, runtime_id)
                        .await
                        .is_err_and(|e| e.code == ErrorCode::DaemonRuntimeUnregistered)
                {
                    tracing::info!(%runtime_id, "closing superseded daemon websocket");
                    break;
                }
                if !forward_relayed_messages(&app, machine_id, runtime_id, &mut socket).await {
                    break;
                }
            }
            outbound = out_rx.recv() => {
                match outbound {
                    Some(msg) => {
                        if app.platform.require_active_daemon_runtime(machine_id, runtime_id).await.is_err()
                            || !send_ws_message(&mut socket, &msg).await {
                            tracing::warn!(runtime_id = %runtime_id, "outbound daemon WS write failed");
                            break;
                        }
                    }
                    None => break,
                }
            }
            Some(signal) = wakeups.next() => {
                if matches!(signal, WorkerControlSignal::WakeDaemon { machine_id: id } if id == machine_id)
                    && !forward_relayed_messages(&app, machine_id, runtime_id, &mut socket).await {
                    break;
                }
            }
            incoming = socket.recv() => {
                last_received = tokio::time::Instant::now();
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(pointer) = app.platform.require_active_daemon_runtime(machine_id, runtime_id).await else {
                            break;
                        };
                        match serde_json::from_str::<DaemonWsMessage>(&text) {
                            Ok(DaemonWsMessage::Heartbeat {
                                daemon_instance_id,
                                observed_platform,
                            }) => {
                                if let Err(err) = app.platform.update_daemon_runtime(
                                    &ctx, runtime_id, DaemonUpdate::Heartbeat { instance_id: daemon_instance_id, observed_platform },
                                ).await {
                                    tracing::warn!(%runtime_id, error = %err, "daemon heartbeat rejected");
                                    break;
                                }
                                let ack = DaemonWsMessage::HeartbeatAck {
                                    next_heartbeat_after_ms: DAEMON_HEARTBEAT_MS,
                                };
                                if !send_ws_message(&mut socket, &ack).await {
                                    break;
                                }
                            }
                            Ok(DaemonWsMessage::ProcessAccept { process_id }) => {
                                let reply = match handle_process_accept(&app, machine_id, &pointer, process_id).await {
                                    Ok(()) => DaemonWsMessage::ProcessAcceptAck { process_id },
                                    Err(err) => ws_error_msg(&err, Some(process_id), None),
                                };
                                if !send_ws_message(&mut socket, &reply).await {
                                    break;
                                }
                            }
                            Ok(DaemonWsMessage::ActionAccept {
                                process_id,
                                process_action_id,
                            }) => {
                                let reply = match handle_action_accept(
                                    &app,
                                    machine_id,
                                    &pointer,
                                    process_id,
                                    process_action_id,
                                )
                                .await
                                {
                                    Ok((process_state, default_output_cursor)) => {
                                        DaemonWsMessage::ActionAcceptAck {
                                            process_id,
                                            process_action_id,
                                            process_state,
                                            default_output_cursor,
                                        }
                                    }
                                    Err(err) => {
                                        ws_error_msg(&err, Some(process_id), Some(process_action_id))
                                    }
                                };
                                if !send_ws_message(&mut socket, &reply).await {
                                    break;
                                }
                            }
                            Ok(DaemonWsMessage::Report { report_id, event }) => {
                                let ack = match handle_process_report(&app, machine_id, &pointer, report_id, &event).await {
                                    Ok(()) => DaemonWsMessage::ReportAck {
                                        ack_status: "committed".to_owned(),
                                        report_id,
                                        error_code: None,
                                        error: None,
                                    },
                                    Err(err) => DaemonWsMessage::ReportAck {
                                        ack_status: "rejected".to_owned(),
                                        report_id,
                                        error_code: Some(format!("{:?}", err.code)),
                                        error: Some(err.message),
                                    },
                                };
                                if !send_ws_message(&mut socket, &ack).await {
                                    break;
                                }
                            }
                            Ok(DaemonWsMessage::SkillReport {
                                request_id,
                                skill_id,
                                state,
                                error_code,
                                error,
                            }) => {
                                handle_skill_report(
                                    &app,
                                    machine_id,
                                    request_id,
                                    skill_id,
                                    &state,
                                    error_code.as_deref(),
                                    error.as_deref(),
                                )
                                .await;
                            }
                            Ok(DaemonWsMessage::ToolCallReport {
                                process_id,
                                key,
                                tool_call_id,
                                state,
                                outcome,
                                content,
                                error_code,
                                error,
                            }) => {
                                if let Err(err) = handle_tool_call_report(
                                    &app,
                                    machine_id,
                                    &pointer,
                                    process_id,
                                    &key,
                                    tool_call_id,
                                    &state,
                                    outcome.as_deref(),
                                    content.as_ref(),
                                    error_code.as_deref(),
                                    error.as_deref(),
                                )
                                .await
                                {
                                    let err_msg = ws_error_msg(&err, Some(process_id), None);
                                    if !send_ws_message(&mut socket, &err_msg).await {
                                        break;
                                    }
                                }
                            }
                            Ok(DaemonWsMessage::ToolCallOffer { process_id, key, .. }) => {
                                // No programmatic executor is wired to this connection. A
                                // negative reply releases the daemon's IPC waiter immediately.
                                let reply = DaemonWsMessage::ToolCallReport {
                                    process_id, key, tool_call_id: None, state: "failed".into(),
                                    outcome: Some("failed".into()), content: None,
                                    error_code: Some("service_unavailable".into()),
                                    error: Some("programmatic tool execution is unavailable".into()),
                                };
                                if !send_ws_message(&mut socket, &reply).await { break; }
                            }
                            Ok(DaemonWsMessage::RuntimeEnded { error_code, error }) => {
                                let reason = error
                                    .as_deref()
                                    .or(error_code.as_deref())
                                    .unwrap_or("runtime_ended");
                                hub.unregister(runtime_id, machine_id);
                                if let Err(err) = app.platform.update_daemon_runtime(
                                    &ctx, runtime_id, DaemonUpdate::End(reason),
                                ).await {
                                    tracing::warn!(%runtime_id, error = %err, "failed marking daemon runtime ended");
                                    break;
                                }
                                let _ = app
                                    .audit
                                    .record(
                                        None,
                                        None,
                                        Some(machine_id),
                                        AuditCategory::MachineDaemon,
                                        "daemon.runtime_ended",
                                        Some(runtime_id.encode()),
                                        AuditOutcome::Succeeded,
                                        Some("ws"),
                                        serde_json::json!({
                                            "reason": reason,
                                            "error_code": error_code,
                                            "error": error,
                                        }),
                                    )
                                    .await;
                                explicitly_ended = true;
                                break;
                            }
                            Ok(DaemonWsMessage::Error {
                                error_code,
                                error,
                                process_id,
                                process_action_id,
                            }) => {
                                tracing::warn!(
                                    runtime_id = %runtime_id,
                                    error_code = ?error_code,
                                    error = %error,
                                    "daemon reported WS protocol error"
                                );
                                let _ = app
                                    .audit
                                    .record(
                                        None,
                                        None,
                                        Some(machine_id),
                                        AuditCategory::MachineDaemon,
                                        "daemon.ws_error",
                                        Some(runtime_id.encode()),
                                        AuditOutcome::Failed,
                                        Some("ws"),
                                        serde_json::json!({
                                            "error_code": error_code,
                                            "error": error,
                                            "process_id": process_id.map(|p| p.encode()),
                                            "process_action_id": process_action_id.map(|p| p.encode()),
                                        }),
                                    )
                                    .await;
                            }
                            Ok(other) => {
                                tracing::debug!(
                                    runtime_id = %runtime_id,
                                    msg = ?other,
                                    "ignoring server-originated message type from daemon"
                                );
                            }
                            Err(err) => {
                                let err_msg = DaemonWsMessage::Error {
                                    error_code: Some("validation_failed".to_owned()),
                                    error: format!("invalid daemon message: {err}"),
                                    process_id: None,
                                    process_action_id: None,
                                };
                                let _ = send_ws_message(&mut socket, &err_msg).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    if !explicitly_ended {
        hub.unregister(runtime_id, machine_id);
        if let Err(err) = app
            .platform
            .update_daemon_runtime(
                &ctx,
                runtime_id,
                DaemonUpdate::End("websocket_disconnected"),
            )
            .await
        {
            tracing::warn!(%runtime_id, error = %err, "failed marking disconnected runtime ended");
        }
    }

    app.deps.metrics.dec_active_daemon_sockets();
    tracing::info!(
        runtime_id = %runtime_id,
        machine_id = %machine_id,
        "daemon websocket disconnected"
    );
}

mod process_reports;
use process_reports::{
    commit_session_changes, handle_action_accept, handle_process_accept, handle_process_report,
    publish_tool_update,
};

async fn handle_skill_report(
    app: &Application,
    machine_id: PublicId,
    request_id: uuid::Uuid,
    skill_id: PublicId,
    state: &str,
    error_code: Option<&str>,
    error: Option<&str>,
) {
    let now = app.deps.clock.now();
    let rec_id = format!("{}:{}", machine_id.encode(), skill_id.encode());
    let _ = app
        .deps
        .resources
        .upsert(StoredResource {
            id: rec_id,
            org_id: None,
            project_id: None,
            parent_id: Some(machine_id.encode()),
            kind: KIND_DAEMON_SKILL_INSTALL.to_owned(),
            name: Some(skill_id.encode()),
            state: Some(state.to_owned()),
            payload: serde_json::json!({
                "request_id": request_id,
                "machine_id": machine_id.encode(),
                "skill_id": skill_id.encode(),
                "state": state,
                "error_code": error_code,
                "error": error,
                "updated_at": now.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await;
    let outcome = if state.eq_ignore_ascii_case("installed") || state.eq_ignore_ascii_case("ready")
    {
        AuditOutcome::Succeeded
    } else {
        AuditOutcome::Failed
    };
    let _ = app
        .audit
        .record(
            None,
            None,
            Some(machine_id),
            AuditCategory::MachineDaemon,
            "daemon.skill_report",
            Some(skill_id.encode()),
            outcome,
            Some("ws"),
            serde_json::json!({
                "request_id": request_id,
                "state": state,
                "error_code": error_code,
                "error": error,
            }),
        )
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_tool_call_report(
    app: &Application,
    machine_id: PublicId,
    pointer: &StoredResource,
    process_id: PublicId,
    key: &str,
    tool_call_id: Option<PublicId>,
    state: &str,
    outcome: Option<&str>,
    content: Option<&serde_json::Value>,
    error_code: Option<&str>,
    error: Option<&str>,
) -> DomainResult<()> {
    let (proc_rec, proc) = load_owned_process(app, machine_id, pointer, process_id).await?;
    let now = app.deps.clock.now();

    if !proc.state.is_live() {
        return Err(DomainError::conflict("process is not active"));
    }
    if let Some(tc_id) = tool_call_id {
        let (mut tc_rec, mut tc) =
            load_owned_non_terminal_tool_call(app, &proc_rec, &proc, tc_id).await?;
        let before = tc_rec.clone();
        let next_tc_state = match state.to_ascii_lowercase().as_str() {
            "running" => ToolCallState::Running,
            "completed" | "failed" | "canceled" | "succeeded" | "timed_out" => {
                ToolCallState::Completed
            }
            _ => return Err(DomainError::validation("unknown tool report state")),
        };
        tc.state = next_tc_state;
        if next_tc_state == ToolCallState::Completed {
            tc.outcome = Some(
                match outcome.unwrap_or(state).to_ascii_lowercase().as_str() {
                    _ if error.is_some()
                        || error_code.is_some()
                        || state.eq_ignore_ascii_case("failed")
                        || state.eq_ignore_ascii_case("timed_out") =>
                    {
                        ToolCallOutcome::Failed
                    }
                    "succeeded" | "ok" | "completed" => ToolCallOutcome::Succeeded,
                    "canceled" | "cancelled" => ToolCallOutcome::Canceled,
                    "denied" => ToolCallOutcome::Denied,
                    _ => ToolCallOutcome::Failed,
                },
            );
            tc.completed_at = Some(now);
            if let Some(val) = content {
                tc.structured_data = Some(val.clone());
                tc.output_text = Some(
                    val.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| val.to_string()),
                );
            } else if let Some(err_text) = error {
                tc.output_text = Some(err_text.to_owned());
            }
        }
        tc_rec.state = Some(tc.state.as_str().to_owned());
        tc_rec.payload = json!(tc);
        tc_rec.updated_at = now;
        commit_session_changes(
            app,
            pointer,
            vec![(Some(proc_rec.clone()), proc_rec), (Some(before), tc_rec)],
        )
        .await?;
        publish_tool_update(app, tc).await;
    }

    let audit_outcome = if error.is_some() || state.eq_ignore_ascii_case("failed") {
        AuditOutcome::Failed
    } else {
        AuditOutcome::Succeeded
    };
    let _ = app
        .audit
        .record(
            Some(proc.org_id),
            Some(proc.project_id),
            Some(machine_id),
            AuditCategory::MachineDaemon,
            "daemon.tool_call_report",
            tool_call_id
                .map(|id| id.encode())
                .or_else(|| Some(process_id.encode())),
            audit_outcome,
            Some("ws"),
            serde_json::json!({
                "process_id": process_id.encode(),
                "key": key,
                "state": state,
                "outcome": outcome,
                "error_code": error_code,
                "error": error,
            }),
        )
        .await;
    Ok(())
}

fn process_state_str(st: ProcessState) -> &'static str {
    match st {
        ProcessState::Queued => "queued",
        ProcessState::Starting => "starting",
        ProcessState::Running => "running",
        ProcessState::Exited => "exited",
        ProcessState::Failed => "failed",
        ProcessState::Killed => "killed",
        ProcessState::Unknown => "unknown",
    }
}

fn append_bounded_output(buf: &mut String, chunk: &str) {
    if buf.len().saturating_add(chunk.len()) <= MAX_PROCESS_OUTPUT_BUFFER_BYTES {
        buf.push_str(chunk);
        return;
    }
    let remaining = MAX_PROCESS_OUTPUT_BUFFER_BYTES.saturating_sub(buf.len());
    if remaining > 0 {
        let mut cut = remaining.min(chunk.len());
        while cut > 0 && !chunk.is_char_boundary(cut) {
            cut -= 1;
        }
        buf.push_str(&chunk[..cut]);
    }
}
