//! Daemon messages between processes. A daemon holds one WebSocket to one API
//! process, while agent turns also run in workers and in other API replicas.
//!
//! The sender stores a message for one exact runtime and wakes its socket
//! owner. The owner claims the row before writing to the socket, so a message
//! is sent at most once and never reaches a replacement session. A sender
//! that sees no claim withdraws the row and knows that nothing was sent.
use super::*;
use crate::platform_service::{KIND_DAEMON_RUNTIME, active_runtime};
use cobordum_domain::machine::DAEMON_MAX_MESSAGE_BYTES;
use cobordum_domain::secret::{SecretEnvelopeAad, SecretKind};
use serde_json::json;

pub const KIND_DAEMON_DISPATCH: &str = "daemon_dispatch";

const MESSAGE: &str = "message";
const CLAIM_WAIT: Duration = Duration::from_secs(5);
/// Repeat the wakeup, since a notification can be lost while a listener reconnects.
const WAKE_INTERVAL: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// A sender that died cannot withdraw its message. Never deliver it late.
const DISPATCH_TTL_SECONDS: i64 = 30;

fn unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::ServiceUnavailable,
        "no active daemon session for this machine",
    )
}

/// Offers can carry secret environment values and standard input. Bind the
/// ciphertext to its row and session, so it cannot be replayed in another.
fn sealing_context(runtime: &str, id: &str) -> SecretEnvelopeAad {
    SecretEnvelopeAad {
        schema_version: 1,
        org_id: KIND_DAEMON_DISPATCH.into(),
        secret_id: id.into(),
        version_id: runtime.into(),
        version_number: 1,
        kind: SecretKind::Generic,
        payload_keys: vec![MESSAGE.into()],
    }
}

impl AgentRuntimeService {
    /// Send to the exact session, wherever its socket is. An error means that
    /// the message was not sent. Success does not prove that the daemon
    /// handled it, which only its reports can.
    pub(super) async fn send_to_daemon(
        &self,
        machine: PublicId,
        runtime: PublicId,
        msg: DaemonWsMessage,
    ) -> DomainResult<()> {
        if let Some(local) = self.get_daemon_dispatch().await {
            match local.dispatch_message(machine, runtime, msg.clone()).await {
                Err(e) if e.code == ErrorCode::DaemonRuntimeUnregistered => {}
                result => return result,
            }
        }
        self.relay_to_daemon(machine, runtime, msg).await
    }

    async fn relay_to_daemon(
        &self,
        machine: PublicId,
        runtime: PublicId,
        msg: DaemonWsMessage,
    ) -> DomainResult<()> {
        let resources = &self.deps.resources;
        resources
            .get(KIND_DAEMON_RUNTIME, &runtime.encode())
            .await?
            .filter(|session| {
                session.parent_id.as_ref() == Some(&machine.encode())
                    && session.state.as_deref() == Some("online")
                    && session.payload["socket_connected"] == true
            })
            .ok_or_else(unavailable)?;

        let id = self.deps.ids.next_uuid().to_string();
        // A stop holds no secret and has no result to compensate. A process
        // without the envelope key can therefore still send one.
        let stop = matches!(msg, DaemonWsMessage::ProcessTerminate { .. });
        let payload = if let DaemonWsMessage::ProcessTerminate { process_id } = &msg {
            json!({"stop": process_id})
        } else {
            let raw =
                serde_json::to_string(&msg).map_err(|e| DomainError::internal(e.to_string()))?;
            if raw.len() > DAEMON_MAX_MESSAGE_BYTES {
                return Err(DomainError::new(
                    ErrorCode::RequestTooLarge,
                    "daemon message exceeds 1 MiB",
                ));
            }
            let sealed = self.deps.secret_crypto.encrypt_payload(
                &sealing_context(&runtime.encode(), &id),
                &BTreeMap::from([(MESSAGE.to_owned(), raw)]),
            )?;
            json!({"sealed": sealed})
        };
        let now = self.deps.clock.now();
        resources
            .upsert(StoredResource {
                id: id.clone(),
                kind: KIND_DAEMON_DISPATCH.into(),
                parent_id: Some(runtime.encode()),
                org_id: None,
                project_id: None,
                name: None,
                state: Some("pending".into()),
                payload,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        let deadline = tokio::time::Instant::now() + CLAIM_WAIT;
        let mut next_wake = tokio::time::Instant::now();
        loop {
            if tokio::time::Instant::now() >= next_wake {
                let signal = WorkerControlSignal::WakeDaemon {
                    machine_id: machine,
                };
                if let Err(e) = self.deps.event_bus.publish_control(signal).await {
                    tracing::warn!(code = ?e.code, "daemon wakeup could not be published");
                }
                next_wake += WAKE_INTERVAL;
            }
            if stop {
                return Ok(());
            }
            tokio::time::sleep(POLL_INTERVAL).await;
            // A failed read says nothing about delivery. Let the withdrawal decide.
            let claimed = match resources.get(KIND_DAEMON_DISPATCH, &id).await {
                Ok(row) => row.is_none_or(|row| row.state.as_deref() != Some("pending")),
                Err(_) => false,
            };
            if !claimed && tokio::time::Instant::now() < deadline {
                continue;
            }
            // If the withdrawal itself fails, delivery is unknown. Report
            // success, so that callers follow the process and keep its record.
            let withdrawn = !claimed
                && resources
                    .transition_state(
                        KIND_DAEMON_DISPATCH,
                        &id,
                        "pending",
                        "withdrawn",
                        self.deps.clock.now(),
                    )
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!(code = ?e.code, "daemon message could not be withdrawn");
                        false
                    });
            if let Err(e) = resources.hard_delete(KIND_DAEMON_DISPATCH, &id).await {
                tracing::warn!(code = ?e.code, "finished daemon message awaits maintenance");
            }
            return if withdrawn {
                Err(unavailable())
            } else {
                Ok(())
            };
        }
    }

    /// Claim the oldest message for this session, if it is still the active
    /// one. Only the owner of its socket may call this.
    pub async fn claim_daemon_message(
        &self,
        machine: PublicId,
        runtime: PublicId,
    ) -> DomainResult<Option<DaemonWsMessage>> {
        let resources = &self.deps.resources;
        let active = runtime;
        let runtime = runtime.encode();
        let mut rows = resources
            .list(KIND_DAEMON_DISPATCH, None, None, Some(&runtime), false)
            .await?;
        rows.retain(|row| row.state.as_deref() == Some("pending"));
        if rows.is_empty() {
            return Ok(None);
        }
        let pointer = resources
            .get(KIND_DAEMON_RUNTIME, &machine.encode())
            .await?
            .ok_or_else(unavailable)?;
        if active_runtime(&pointer, machine)? != active {
            return Err(unavailable());
        }
        rows.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        let now = self.deps.clock.now();
        for row in rows {
            if expired(&row, now) {
                continue;
            }
            let mut sent = row.clone();
            sent.state = Some("sent".into());
            sent.payload = json!({});
            sent.updated_at = now;
            if !resources
                .compare_and_write(vec![(Some(row.clone()), sent)])
                .await?
            {
                continue;
            }
            if let Some(process) = row.payload["stop"].as_str() {
                // Nobody waits for a stop.
                resources.hard_delete(KIND_DAEMON_DISPATCH, &row.id).await?;
                let process_id = PublicId::parse(IdKind::Process, process)?;
                return Ok(Some(DaemonWsMessage::ProcessTerminate { process_id }));
            }
            let corrupt = || DomainError::internal("corrupt daemon message");
            let sealed =
                serde_json::from_value(row.payload["sealed"].clone()).map_err(|_| corrupt())?;
            let opened = self
                .deps
                .secret_crypto
                .decrypt_payload(&sealing_context(&runtime, &row.id), &sealed)?;
            return opened
                .get(MESSAGE)
                .and_then(|raw| serde_json::from_str(raw).ok())
                .map(Some)
                .ok_or_else(corrupt);
        }
        Ok(None)
    }

    /// Remove messages whose sender or receiver stopped before finishing.
    pub(crate) async fn purge_daemon_messages(&self, now: DateTime<Utc>) -> DomainResult<()> {
        let resources = &self.deps.resources;
        for row in resources
            .list(KIND_DAEMON_DISPATCH, None, None, None, false)
            .await?
        {
            if expired(&row, now) {
                resources.hard_delete(KIND_DAEMON_DISPATCH, &row.id).await?;
            }
        }
        Ok(())
    }
}

fn expired(row: &StoredResource, now: DateTime<Utc>) -> bool {
    now - row.created_at > chrono::Duration::seconds(DISPATCH_TTL_SECONDS)
}
