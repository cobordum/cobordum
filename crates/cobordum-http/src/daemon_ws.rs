use crate::auth_extract::AuthPrincipal;
use crate::error::ApiResult;
use async_trait::async_trait;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, State, WebSocketUpgrade};
use axum::response::IntoResponse;
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::{KIND_PROCESS, KIND_TOOL_CALL, ToolCallRecord};
use cobordum_app::platform_service::KIND_DAEMON_RUNTIME;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{SseStreamEvent, ToolCallUpdateEvent};
use cobordum_domain::execution::{ToolCallOutcome, ToolCallState};
use cobordum_domain::machine::{
    DAEMON_MAX_MESSAGE_BYTES, DaemonWsMessage, ProcessRecord, ProcessState,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::AuthContext;
use cobordum_ports::machine_provider::DaemonDispatchPort;
use cobordum_ports::storage::StoredResource;
use dashmap::DashMap;
use std::sync::{Arc, OnceLock};
use tokio::sync::mpsc;

pub const KIND_DAEMON_SKILL_INSTALL: &str = "daemon_skill_install";
const MAX_PROCESS_OUTPUT_BUFFER_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 10_000;

/// In-process real-time hub tracking active Machine Daemon WebSocket sessions so control-plane
/// commands (`ProcessOffer`, `ProcessTerminate`, `ActionOffer`, `SkillOffer`, `ToolCallOffer`,
/// `ToolCallCancel`) can be pushed immediately to connected daemons and multiplexed with incoming
/// socket frames via `tokio::select!`.
#[derive(Debug, Default)]
pub struct DaemonWsHub {
    by_runtime: DashMap<PublicId, mpsc::UnboundedSender<DaemonWsMessage>>,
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
    async fn is_machine_connected(&self, machine_id: PublicId) -> bool {
        global_daemon_ws_hub().is_machine_connected(machine_id)
    }

    async fn dispatch_message(
        &self,
        machine_id: PublicId,
        msg: DaemonWsMessage,
    ) -> DomainResult<()> {
        global_daemon_ws_hub().send_to_machine(machine_id, msg)
    }
}

impl DaemonWsHub {
    pub fn register(
        &self,
        runtime_id: PublicId,
        machine_id: PublicId,
        tx: mpsc::UnboundedSender<DaemonWsMessage>,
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
        tx.send(msg).map_err(|_| {
            DomainError::new(
                ErrorCode::DaemonRuntimeUnregistered,
                "daemon runtime websocket channel closed",
            )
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
    Path(runtime_id): Path<String>,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let rt_id = PublicId::parse(IdKind::DaemonRuntime, &runtime_id)?;
    let rec = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &rt_id.encode())
        .await?
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::DaemonRuntimeUnregistered,
                "daemon runtime is not registered",
            )
        })?;
    if rec.parent_id.as_deref() != Some(&ctx.principal_id.encode()) {
        return Err(DomainError::forbidden("daemon runtime belongs to another machine").into());
    }
    if rec.state.as_deref() == Some("ended") {
        return Err(DomainError::new(
            ErrorCode::DaemonRuntimeUnregistered,
            "daemon runtime has already ended",
        )
        .into());
    }
    app.agent_runtime
        .attach_daemon_dispatch(Arc::new(GlobalDaemonWsDispatch))
        .await;
    Ok(ws
        .max_message_size(DAEMON_MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_daemon_socket(app, ctx, rt_id, socket)))
}

async fn send_ws_message(socket: &mut WebSocket, msg: &DaemonWsMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(raw) => socket.send(Message::Text(raw.into())).await.is_ok(),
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
    if proc.machine_id != machine_id {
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
    if let Some(bound_tc) = proc_rec
        .payload
        .get("tool_call_id")
        .and_then(serde_json::Value::as_str)
        && bound_tc != tc_id.encode()
    {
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
    if tc.org_id != proc.org_id || tc.project_id != proc.project_id || tc.agent_id != proc.agent_id
    {
        return Err(DomainError::forbidden(
            "tool call belongs to another tenant or agent",
        ));
    }
    if tc.state.is_terminal() {
        return Err(DomainError::new(
            ErrorCode::ToolCallAlreadyCompleted,
            "tool call is already in a terminal state",
        ));
    }
    Ok((tc_rec, tc))
}

/// Returns `true` ONLY if the durable machine-keyed `KIND_DAEMON_RUNTIME` record has no
/// `"active_runtime_id"` recorded OR its `"active_runtime_id"` equals `runtime_id.encode()`.
/// Prevents a stale runtime ending on another API replica (or pre-WS reconnect) from clobbering
/// a newer healthy runtime.
pub(crate) async fn is_durable_active_runtime(
    app: &Application,
    machine_id: PublicId,
    runtime_id: PublicId,
) -> bool {
    let rt_enc = runtime_id.encode();
    match app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &machine_id.encode())
        .await
    {
        Ok(Some(rec)) => match rec
            .payload
            .get("active_runtime_id")
            .and_then(serde_json::Value::as_str)
        {
            Some(active_id) => active_id == rt_enc,
            None => true,
        },
        _ => true,
    }
}

/// Persists `"active_runtime_id"` on the durable machine-keyed `KIND_DAEMON_RUNTIME` record.
pub(crate) async fn set_durable_active_runtime(
    app: &Application,
    machine_id: PublicId,
    runtime_id: PublicId,
) {
    if let Ok(Some(mut mach_rt)) = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &machine_id.encode())
        .await
    {
        if let Some(obj) = mach_rt.payload.as_object_mut() {
            obj.insert(
                "active_runtime_id".to_owned(),
                serde_json::json!(runtime_id.encode()),
            );
        }
        mach_rt.updated_at = app.deps.clock.now();
        let _ = app.deps.resources.upsert(mach_rt).await;
    }
}

async fn handle_daemon_socket(
    app: Application,
    ctx: AuthContext,
    runtime_id: PublicId,
    mut socket: WebSocket,
) {
    let machine_id = ctx.principal_id;
    let hub = global_daemon_ws_hub();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<DaemonWsMessage>();
    hub.register(runtime_id, machine_id, out_tx);

    tracing::info!(
        runtime_id = %runtime_id,
        machine_id = %machine_id,
        "daemon websocket connected"
    );
    app.deps.metrics.inc_active_daemon_sockets();

    let mut explicitly_ended = false;

    loop {
        tokio::select! {
            outbound = out_rx.recv() => {
                match outbound {
                    Some(msg) => {
                        if !send_ws_message(&mut socket, &msg).await {
                            tracing::warn!(runtime_id = %runtime_id, "outbound daemon WS write failed");
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<DaemonWsMessage>(&text) {
                            Ok(DaemonWsMessage::Heartbeat {
                                daemon_instance_id,
                                observed_platform,
                            }) => {
                                handle_heartbeat(
                                    &app,
                                    &ctx,
                                    runtime_id,
                                    machine_id,
                                    daemon_instance_id,
                                    observed_platform,
                                )
                                .await;
                                let ack = DaemonWsMessage::HeartbeatAck {
                                    next_heartbeat_after_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
                                };
                                if !send_ws_message(&mut socket, &ack).await {
                                    break;
                                }
                            }
                            Ok(DaemonWsMessage::ProcessAccept { process_id }) => {
                                let reply = match handle_process_accept(&app, machine_id, process_id).await {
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
                                let ack = match handle_process_report(&app, machine_id, report_id, &event).await {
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
                            Ok(DaemonWsMessage::RuntimeEnded { error_code, error }) => {
                                let reason = error
                                    .as_deref()
                                    .or(error_code.as_deref())
                                    .unwrap_or("runtime_ended");
                                let was_active = hub.unregister(runtime_id, machine_id);
                                if was_active
                                    && is_durable_active_runtime(&app, machine_id, runtime_id).await
                                    && let Err(err) = app
                                        .platform
                                        .end_daemon_runtime(&ctx, machine_id, Some(reason))
                                        .await
                                {
                                    tracing::warn!(
                                        runtime_id = %runtime_id,
                                        error = %err,
                                        "failed marking daemon runtime ended"
                                    );
                                }
                                mark_runtime_record_ended(&app, runtime_id, reason).await;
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
        let was_active = hub.unregister(runtime_id, machine_id);
        if was_active
            && is_durable_active_runtime(&app, machine_id, runtime_id).await
            && let Err(err) = app
                .platform
                .end_daemon_runtime(&ctx, machine_id, Some("websocket_disconnected"))
                .await
        {
            tracing::warn!(
                runtime_id = %runtime_id,
                machine_id = %machine_id,
                error = %err,
                "failed to mark daemon runtime offline on disconnect"
            );
        }
        mark_runtime_record_ended(&app, runtime_id, "websocket_disconnected").await;
    }

    app.deps.metrics.dec_active_daemon_sockets();
    tracing::info!(
        runtime_id = %runtime_id,
        machine_id = %machine_id,
        "daemon websocket disconnected"
    );
}

async fn handle_heartbeat(
    app: &Application,
    ctx: &AuthContext,
    runtime_id: PublicId,
    machine_id: PublicId,
    daemon_instance_id: uuid::Uuid,
    observed_platform: Option<serde_json::Value>,
) {
    // Capture current durable active_runtime_id BEFORE heartbeat_daemon_runtime upserts the
    // machine-keyed record so a stale runtime heartbeat can never clobber a newer active runtime.
    let prior_active_rt = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &machine_id.encode())
        .await
        .ok()
        .flatten()
        .and_then(|r| {
            r.payload
                .get("active_runtime_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| PublicId::parse(IdKind::DaemonRuntime, s).ok())
        });
    if let Err(err) = app
        .platform
        .heartbeat_daemon_runtime(
            ctx,
            machine_id,
            daemon_instance_id,
            observed_platform.clone(),
        )
        .await
    {
        tracing::warn!(
            runtime_id = %runtime_id,
            machine_id = %machine_id,
            error = %err,
            "heartbeat_daemon_runtime failed"
        );
    } else {
        let effective_active = prior_active_rt.unwrap_or(runtime_id);
        set_durable_active_runtime(app, machine_id, effective_active).await;
    }
    if let Ok(Some(mut rt_rec)) = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &runtime_id.encode())
        .await
    {
        let now = app.deps.clock.now();
        rt_rec.state = Some("online".to_owned());
        rt_rec.updated_at = now;
        if let Some(obj) = rt_rec.payload.as_object_mut() {
            obj.insert(
                "daemon_instance_id".to_owned(),
                serde_json::json!(daemon_instance_id),
            );
            obj.insert(
                "last_heartbeat_at".to_owned(),
                serde_json::json!(now.to_rfc3339()),
            );
            obj.insert("state".to_owned(), serde_json::json!("online"));
            if let Some(plat) = observed_platform {
                obj.insert("observed_platform".to_owned(), plat);
            }
        }
        let _ = app.deps.resources.upsert(rt_rec).await;
    }
}

async fn handle_process_accept(
    app: &Application,
    machine_id: PublicId,
    process_id: PublicId,
) -> DomainResult<()> {
    let (mut rec, mut proc) = load_owned_process(app, machine_id, process_id).await?;
    let now = app.deps.clock.now();
    proc.state = ProcessState::Running;
    proc.updated_at = now;
    rec.payload = serde_json::to_value(&proc).map_err(|e| DomainError::internal(e.to_string()))?;
    rec.state = Some("running".to_owned());
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;
    let _ = app
        .audit
        .record(
            Some(proc.org_id),
            Some(proc.project_id),
            Some(machine_id),
            AuditCategory::MachineDaemon,
            "daemon.process_accepted",
            Some(process_id.encode()),
            AuditOutcome::Succeeded,
            Some("ws"),
            serde_json::json!({"state": "running", "agent_id": proc.agent_id.encode()}),
        )
        .await;
    Ok(())
}

async fn handle_action_accept(
    app: &Application,
    machine_id: PublicId,
    process_id: PublicId,
    process_action_id: PublicId,
) -> DomainResult<(ProcessState, u64)> {
    let (_rec, proc) = load_owned_process(app, machine_id, process_id).await?;
    let state = proc.state;
    let cursor = proc.output_buffer.len() as u64;
    let _ = app
        .audit
        .record(
            Some(proc.org_id),
            Some(proc.project_id),
            Some(machine_id),
            AuditCategory::MachineDaemon,
            "daemon.action_accepted",
            Some(process_action_id.encode()),
            AuditOutcome::Succeeded,
            Some("ws"),
            serde_json::json!({
                "process_id": process_id.encode(),
                "process_state": state,
                "output_cursor": cursor,
            }),
        )
        .await;
    Ok((state, cursor))
}

async fn handle_process_report(
    app: &Application,
    machine_id: PublicId,
    report_id: uuid::Uuid,
    event: &serde_json::Value,
) -> DomainResult<()> {
    let now = app.deps.clock.now();
    let pid_s = event
        .get("process_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| DomainError::validation("report event requires process_id"))?;
    let pid = PublicId::parse(IdKind::Process, pid_s)?;
    let (mut rec, mut proc) = load_owned_process(app, machine_id, pid).await?;

    let status_str = event
        .get("status")
        .or_else(|| event.get("state"))
        .or_else(|| event.get("kind"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("running");
    let exit_code = event
        .get("exit_code")
        .and_then(serde_json::Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());

    let mut chunk = String::new();
    if let Some(out) = event.get("output").and_then(serde_json::Value::as_str) {
        chunk.push_str(out);
    }
    if let Some(stdout) = event.get("stdout").and_then(serde_json::Value::as_str) {
        chunk.push_str(stdout);
    }
    if let Some(stderr) = event.get("stderr").and_then(serde_json::Value::as_str) {
        if !chunk.is_empty() && !stderr.is_empty() {
            chunk.push('\n');
        }
        chunk.push_str(stderr);
    }

    let next_state = parse_process_state(status_str, exit_code);
    if !chunk.is_empty() {
        append_bounded_output(&mut proc.output_buffer, &chunk);
    }
    if let Some(code) = exit_code {
        proc.exit_code = Some(code);
    }
    if let Some(st) = next_state {
        proc.state = st;
    }
    proc.updated_at = now;
    let final_output = proc.output_buffer.clone();

    // Validate linked tool call BEFORE persisting process update so rejected reports are atomic
    let linked_tc = if let Some(tc_str) = event
        .get("tool_call_id")
        .and_then(serde_json::Value::as_str)
    {
        let tc_id = PublicId::parse(IdKind::ToolCall, tc_str)?;
        Some(load_owned_non_terminal_tool_call(app, &rec, &proc, tc_id).await?)
    } else {
        None
    };

    // Preserve any bound metadata (e.g. tool_call_id) alongside canonical ProcessRecord fields
    let bound_tc_id = rec
        .payload
        .get("tool_call_id")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut proc_val =
        serde_json::to_value(&proc).map_err(|e| DomainError::internal(e.to_string()))?;
    if let (Some(bt), Some(obj)) = (bound_tc_id, proc_val.as_object_mut()) {
        obj.insert("tool_call_id".to_owned(), serde_json::json!(bt));
    }
    rec.state = Some(process_state_str(proc.state).to_owned());
    rec.payload = proc_val;
    rec.updated_at = now;
    app.deps.resources.upsert(rec).await?;

    if let Some((mut tc_rec, mut tc)) = linked_tc {
        let is_terminal = matches!(
            next_state,
            Some(ProcessState::Exited | ProcessState::Failed | ProcessState::Killed)
        );
        if is_terminal {
            tc.state = ToolCallState::Completed;
            tc.outcome = Some(match (next_state, exit_code) {
                (Some(ProcessState::Exited), Some(0) | None) => ToolCallOutcome::Succeeded,
                (Some(ProcessState::Killed), _) => ToolCallOutcome::Canceled,
                _ => ToolCallOutcome::Failed,
            });
            tc.output_text = Some(final_output);
            tc.completed_at = Some(now);
        } else {
            tc.state = ToolCallState::Running;
        }
        tc_rec.state = Some(
            serde_json::to_string(&tc.state)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned(),
        );
        tc_rec.payload =
            serde_json::to_value(&tc).map_err(|e| DomainError::internal(e.to_string()))?;
        tc_rec.updated_at = now;
        app.deps.resources.upsert(tc_rec).await?;

        let root_agent_id = app
            .agent_runtime
            .get_agent_internal(tc.agent_id)
            .await
            .map(|a| a.root_agent_id)
            .unwrap_or(tc.agent_id);
        let update_ev = SseStreamEvent::ToolCallUpdate(ToolCallUpdateEvent {
            org_id: tc.org_id,
            project_id: tc.project_id,
            agent_id: tc.agent_id,
            agent_profile_id: None,
            parent_agent_id: None,
            root_agent_id,
            tool_call_id: tc.id,
            parent_tool_call_id: None,
            state: tc.state,
            name: Some(tc.name),
            input: None,
            interaction_update: None,
        });
        let _ = app
            .deps
            .event_bus
            .publish_agent_stream(root_agent_id, update_ev.clone())
            .await;
        if tc.agent_id != root_agent_id {
            let _ = app
                .deps
                .event_bus
                .publish_agent_stream(tc.agent_id, update_ev)
                .await;
        }
    }

    let _ = app
        .audit
        .record(
            Some(proc.org_id),
            Some(proc.project_id),
            Some(machine_id),
            AuditCategory::MachineDaemon,
            "daemon.process_report",
            Some(pid.encode()),
            AuditOutcome::Succeeded,
            Some("ws"),
            serde_json::json!({
                "report_id": report_id,
                "status": status_str,
                "exit_code": exit_code,
                "agent_id": proc.agent_id.encode(),
            }),
        )
        .await;
    Ok(())
}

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
    process_id: PublicId,
    key: &str,
    tool_call_id: Option<PublicId>,
    state: &str,
    outcome: Option<&str>,
    content: Option<&serde_json::Value>,
    error_code: Option<&str>,
    error: Option<&str>,
) -> DomainResult<()> {
    let (proc_rec, proc) = load_owned_process(app, machine_id, process_id).await?;
    let now = app.deps.clock.now();

    if let Some(tc_id) = tool_call_id {
        let (mut tc_rec, mut tc) =
            load_owned_non_terminal_tool_call(app, &proc_rec, &proc, tc_id).await?;
        let next_tc_state = match state.to_ascii_lowercase().as_str() {
            "running" => ToolCallState::Running,
            "completed" | "failed" | "canceled" | "succeeded" | "timed_out" => {
                ToolCallState::Completed
            }
            _ => tc.state,
        };
        tc.state = next_tc_state;
        if next_tc_state == ToolCallState::Completed {
            tc.outcome = Some(
                match outcome.unwrap_or(state).to_ascii_lowercase().as_str() {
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
        tc_rec.state = Some(
            serde_json::to_string(&tc.state)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned(),
        );
        tc_rec.payload =
            serde_json::to_value(&tc).map_err(|e| DomainError::internal(e.to_string()))?;
        tc_rec.updated_at = now;
        app.deps.resources.upsert(tc_rec).await?;

        let root_agent_id = app
            .agent_runtime
            .get_agent_internal(tc.agent_id)
            .await
            .map(|a| a.root_agent_id)
            .unwrap_or(tc.agent_id);
        let update_ev = SseStreamEvent::ToolCallUpdate(ToolCallUpdateEvent {
            org_id: tc.org_id,
            project_id: tc.project_id,
            agent_id: tc.agent_id,
            agent_profile_id: None,
            parent_agent_id: None,
            root_agent_id,
            tool_call_id: tc.id,
            parent_tool_call_id: None,
            state: tc.state,
            name: Some(tc.name),
            input: None,
            interaction_update: None,
        });
        let _ = app
            .deps
            .event_bus
            .publish_agent_stream(root_agent_id, update_ev.clone())
            .await;
        if tc.agent_id != root_agent_id {
            let _ = app
                .deps
                .event_bus
                .publish_agent_stream(tc.agent_id, update_ev)
                .await;
        }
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

async fn mark_runtime_record_ended(app: &Application, runtime_id: PublicId, reason: &str) {
    if let Ok(Some(mut rt_rec)) = app
        .deps
        .resources
        .get(KIND_DAEMON_RUNTIME, &runtime_id.encode())
        .await
    {
        let now = app.deps.clock.now();
        rt_rec.state = Some("ended".to_owned());
        rt_rec.updated_at = now;
        if let Some(obj) = rt_rec.payload.as_object_mut() {
            obj.insert("state".to_owned(), serde_json::json!("ended"));
            obj.insert("end_reason".to_owned(), serde_json::json!(reason));
            obj.insert("ended_at".to_owned(), serde_json::json!(now.to_rfc3339()));
        }
        let _ = app.deps.resources.upsert(rt_rec).await;
    }
}

fn parse_process_state(status: &str, exit_code: Option<i32>) -> Option<ProcessState> {
    match status.to_ascii_lowercase().as_str() {
        "queued" => Some(ProcessState::Queued),
        "starting" => Some(ProcessState::Starting),
        "running" | "output" => Some(ProcessState::Running),
        "exited" | "completed" | "done" => Some(ProcessState::Exited),
        "failed" | "error" => Some(ProcessState::Failed),
        "killed" | "canceled" | "cancelled" | "terminated" => Some(ProcessState::Killed),
        _ => exit_code.map(|c| {
            if c == 0 {
                ProcessState::Exited
            } else {
                ProcessState::Failed
            }
        }),
    }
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
