use crate::auth_extract::AuthPrincipal;
use crate::error::ApiResult;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, State, WebSocketUpgrade};
use axum::response::IntoResponse;
use cobordum_app::Application;
use cobordum_app::platform_service::KIND_DAEMON_RUNTIME;
use cobordum_domain::error::{DomainError, ErrorCode};
use cobordum_domain::machine::{DAEMON_MAX_MESSAGE_BYTES, DaemonWsMessage};
use cobordum_domain::public_id::{IdKind, PublicId};

/// Outbound Machine Daemon WebSocket endpoint (`GET /api/v1/daemon/runtimes/{runtimeID}/socket`).
/// Verifies runtime ownership (`parent_id == ctx.principal_id`) and tracks sockets atomically.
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
    Ok(ws
        .max_message_size(DAEMON_MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_daemon_socket(app, rt_id, socket)))
}

async fn handle_daemon_socket(app: Application, runtime_id: PublicId, mut socket: WebSocket) {
    tracing::info!(runtime_id = %runtime_id, "daemon websocket connected");
    app.deps.metrics.inc_active_daemon_sockets();

    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            Message::Text(text) => match serde_json::from_str::<DaemonWsMessage>(&text) {
                Ok(DaemonWsMessage::Heartbeat { .. }) => {
                    let ack = DaemonWsMessage::HeartbeatAck {
                        next_heartbeat_after_ms: 10_000,
                    };
                    if let Ok(raw) = serde_json::to_string(&ack) {
                        let _ = socket.send(Message::Text(raw.into())).await;
                    }
                }
                Ok(DaemonWsMessage::ProcessAccept { process_id }) => {
                    let ack = DaemonWsMessage::ProcessAcceptAck { process_id };
                    if let Ok(raw) = serde_json::to_string(&ack) {
                        let _ = socket.send(Message::Text(raw.into())).await;
                    }
                }
                Ok(DaemonWsMessage::Report { report_id, .. }) => {
                    let ack = DaemonWsMessage::ReportAck {
                        ack_status: "committed".to_owned(),
                        report_id,
                        error_code: None,
                        error: None,
                    };
                    if let Ok(raw) = serde_json::to_string(&ack) {
                        let _ = socket.send(Message::Text(raw.into())).await;
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    let err_msg = DaemonWsMessage::Error {
                        error_code: Some("validation_failed".to_owned()),
                        error: format!("invalid daemon message: {err}"),
                        process_id: None,
                        process_action_id: None,
                    };
                    if let Ok(raw) = serde_json::to_string(&err_msg) {
                        let _ = socket.send(Message::Text(raw.into())).await;
                    }
                    break;
                }
            },
            Message::Ping(p) => {
                let _ = socket.send(Message::Pong(p)).await;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    app.deps.metrics.dec_active_daemon_sockets();
    tracing::info!(runtime_id = %runtime_id, "daemon websocket disconnected");
}
