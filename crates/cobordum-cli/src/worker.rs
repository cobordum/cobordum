//! Fair, bounded worker dispatch. The queue page only discovers owners.
//! Agent state and queue priority determine the runnable input at claim time.
use super::{
    Application, DomainError, DomainResult, ErrorCode, IdKind, PublicId, RuntimeRole,
    wait_for_shutdown,
};
use cobordum_app::agent_runtime_service::{KIND_AGENT_INPUT, KIND_EXEC_GRANT};
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_ports::event_bus::WorkerControlSignal;
use cobordum_ports::storage::{ResourceCursor, StoredResource};
use futures::StreamExt as _;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::{Id, JoinError, JoinSet};

const MAX_ACTIVE: usize = 32;
const PAGE: usize = 64;

#[derive(Clone, PartialEq, Eq)]
enum Job {
    Turn(PublicId),
    Grant(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Queue {
    Turns,
    Grants,
}

pub(super) struct WorkerTasks {
    zone: &'static str,
    queues: Vec<Queue>,
    shutdown: watch::Receiver<bool>,
    tasks: JoinSet<()>,
    active: BTreeMap<Id, Job>,
    received: Option<ResourceCursor>,
    grants: Option<ResourceCursor>,
}

impl WorkerTasks {
    pub(super) fn new(role: RuntimeRole, shutdown: watch::Receiver<bool>) -> DomainResult<Self> {
        use Queue::{Grants, Turns};
        // Labels are for logs and audit only. Queue ownership follows the
        // same role used to construct the application's adapters.
        let (zone, queues) = match role {
            RuntimeRole::DevAllInOne => ("all_in_one_worker", vec![Turns, Grants]),
            RuntimeRole::UnifiedWorker => ("unified_worker", vec![Turns, Grants]),
            RuntimeRole::LlmSandbox => ("llm_reasoning_sandbox", vec![Turns]),
            RuntimeRole::ExecSandbox => ("tool_execution_sandbox", vec![Grants]),
            RuntimeRole::Api | RuntimeRole::Maintenance | RuntimeRole::AuditVerify => {
                return Err(DomainError::validation("role has no execution queue"));
            }
        };
        Ok(Self {
            zone,
            queues,
            shutdown,
            tasks: JoinSet::new(),
            active: BTreeMap::new(),
            received: None,
            grants: None,
        })
    }

    fn finished(&mut self, result: Result<(Id, ()), JoinError>) {
        let id = match result {
            Ok((id, ())) => id,
            Err(error) => {
                tracing::error!(%error, "worker task failed");
                error.id()
            }
        };
        self.active.remove(&id);
    }

    pub(super) async fn poll(&mut self, app: &Application) {
        while let Some(result) = self.tasks.try_join_next_with_id() {
            self.finished(result);
        }
        // Alternate priority so a busy agent queue cannot starve the tool worker.
        for i in 0..self.queues.len() {
            self.dispatch_page(app, self.queues[i]).await;
        }
        self.queues.reverse();
    }

    async fn dispatch_page(&mut self, app: &Application, queue: Queue) {
        let zone = self.zone;
        if self.active.len() == MAX_ACTIVE {
            return;
        }
        let (kind, state, cursor) = match queue {
            Queue::Grants => (KIND_EXEC_GRANT, "pending", &mut self.grants),
            Queue::Turns => (KIND_AGENT_INPUT, "received", &mut self.received),
        };
        let rows = tokio::select! {
            biased;
            _ = crate::wait_for_shutdown(&mut self.shutdown) => return,
            rows = app.deps.resources.list_by_state_after(kind, state, cursor.clone(), PAGE) => rows,
        };
        let rows = match rows {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(zone, kind, %error, "failed to read worker queue");
                return;
            }
        };
        let end = rows.len() < PAGE;
        for row in rows {
            if self.active.len() == MAX_ACTIVE || *self.shutdown.borrow() {
                return;
            }
            // Advance past blocked, malformed and duplicate owners too. Only wrap
            // after reaching the end. New rows ahead of the cursor wait one lap.
            *cursor = Some((row.created_at, row.id.clone()));
            let job = if queue == Queue::Grants {
                Job::Grant(row.id.clone())
            } else if let Some(id) = row
                .parent_id
                .as_deref()
                .and_then(|id| PublicId::parse(IdKind::Agent, id).ok())
            {
                Job::Turn(id)
            } else {
                tracing::warn!(zone, input_id = %row.id, "queued input has no agent");
                continue;
            };
            if self.active.values().any(|running| *running == job) {
                continue;
            }
            let app = app.clone();
            let key = job.clone();
            let shutdown = self.shutdown.clone();
            let handle = self.tasks.spawn(async move {
                if *shutdown.borrow() {
                    return;
                }
                match job {
                    Job::Turn(agent_id) => {
                        let runtime = &app.agent_runtime;
                        match runtime.next_runnable_input(agent_id).await {
                            Ok(Some(input)) => {
                                if let Err(error) = runtime.run_worker_turn(agent_id, input, &shutdown).await {
                                    if matches!(error.code, ErrorCode::Conflict | ErrorCode::StateTransitionConflict) {
                                        tracing::debug!(zone, %agent_id, %error, "worker agent turn deferred");
                                    } else {
                                        tracing::error!(zone, %agent_id, code = ?error.code, "worker agent turn failed");
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(error) => tracing::warn!(zone, %agent_id, %error, "cannot select queued input"),
                        }
                    }
                    Job::Grant(_) => process_single_exec_grant(&app, zone, row).await,
                }
            });
            self.active.insert(handle.id(), key);
        }
        if end {
            *cursor = None;
        }
    }

    pub(super) async fn shutdown(&mut self) -> DomainResult<()> {
        let finish = async {
            while let Some(result) = self.tasks.join_next_with_id().await {
                self.finished(result);
            }
        };
        if tokio::time::timeout(Duration::from_secs(25), finish)
            .await
            .is_err()
        {
            tracing::warn!(remaining = self.tasks.len(), "worker grace period elapsed");
            self.tasks.shutdown().await;
            self.active.clear();
            return Err(DomainError::internal(
                "worker shutdown grace period elapsed",
            ));
        }
        Ok(())
    }
}

/// Periodic SQL polling continues if the control stream disconnects.
pub(super) async fn run_worker_loop(
    app: Application,
    role: RuntimeRole,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> DomainResult<()> {
    let mut tasks = WorkerTasks::new(role, shutdown_rx.clone())?;
    let zone = tasks.zone;
    tracing::info!(
        zone,
        sandbox_mode = ?app.deps.config.sandbox_mode,
        "worker loop online and processing queued work"
    );

    let mut control_rx = Some(app.deps.event_bus.subscribe_control().await?);
    let mut connected_at: Option<Instant> = Some(Instant::now());
    let mut reconnect_backoff_secs: u64 = 1;
    let mut next_reconnect_at: Option<tokio::time::Instant> = None;

    let mut poll = tokio::time::interval(Duration::from_secs(2));

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if let Some(rx) = control_rx.as_mut() {
            tokio::select! {
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                msg = rx.next() => {
                    match msg {
                        Some(WorkerControlSignal::CancelAgent { agent_id, runtime_lock_id }) => {
                            tracing::debug!(zone, %agent_id, "forwarding CancelAgent signal");
                            app.agent_runtime.handle_cancel_signal_for_lock(agent_id, runtime_lock_id).await;
                        }
                        Some(signal) => {
                            tracing::debug!(zone, ?signal, "received worker control signal");
                            tasks.poll(&app).await;
                        }
                        None => {
                            if connected_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(5)) {
                                reconnect_backoff_secs = 1;
                            }
                            tracing::warn!(
                                zone,
                                backoff_secs = reconnect_backoff_secs,
                                "worker control event stream disconnected; reconnecting with exponential backoff"
                            );
                            control_rx = None;
                            connected_at = None;
                            next_reconnect_at = Some(
                                tokio::time::Instant::now()
                                    + Duration::from_secs(reconnect_backoff_secs),
                            );
                            reconnect_backoff_secs = reconnect_backoff_secs.saturating_mul(2).min(30);
                        }
                    }
                }
                _ = poll.tick() => {
                    tasks.poll(&app).await;
                }
            }
        } else {
            let deadline = next_reconnect_at.unwrap_or_else(|| {
                tokio::time::Instant::now() + Duration::from_secs(reconnect_backoff_secs)
            });
            tokio::select! {
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                _ = poll.tick() => {
                    tasks.poll(&app).await;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    match app.deps.event_bus.subscribe_control().await {
                        Ok(new_rx) => {
                            tracing::info!(zone, "reconnected worker control event stream");
                            control_rx = Some(new_rx);
                            connected_at = Some(Instant::now());
                            next_reconnect_at = None;
                        }
                        Err(err) => {
                            tracing::warn!(
                                zone,
                                error = %err,
                                next_backoff_secs = reconnect_backoff_secs,
                                "failed to reconnect worker control event stream; retrying with backoff"
                            );
                            next_reconnect_at = Some(
                                tokio::time::Instant::now()
                                    + Duration::from_secs(reconnect_backoff_secs),
                            );
                            reconnect_backoff_secs = reconnect_backoff_secs.saturating_mul(2).min(30);
                        }
                    }
                }
            }
        }
    }

    tasks.shutdown().await?;
    tracing::info!(zone, "worker loop stopped");
    Ok(())
}

async fn process_single_exec_grant(app: &Application, zone: &'static str, rec: StoredResource) {
    let org_id = rec
        .org_id
        .as_deref()
        .and_then(|s| PublicId::parse(IdKind::Organization, s).ok());
    let project_id = rec
        .project_id
        .as_deref()
        .and_then(|s| PublicId::parse(IdKind::Project, s).ok());
    let agent_id = rec
        .payload
        .get("agent_id")
        .or_else(|| rec.payload.pointer("/intent/agent_id"))
        .and_then(serde_json::Value::as_str)
        .or(rec.parent_id.as_deref())
        .and_then(|s| PublicId::parse(IdKind::Agent, s).ok());
    let tool_name = rec
        .name
        .as_deref()
        .or_else(|| {
            rec.payload
                .pointer("/grant/tool_name")
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or("unknown");

    match app
        .agent_runtime
        .execute_pending_zone_b_grant(&rec.id)
        .await
    {
        Ok(receipt) => {
            let _ = app
                .audit
                .record(
                    org_id,
                    project_id,
                    None,
                    AuditCategory::ContractBroker,
                    "exec_worker.grant_executed",
                    Some(receipt.tool_call_id.encode()),
                    if receipt.succeeded {
                        AuditOutcome::Succeeded
                    } else {
                        AuditOutcome::Failed
                    },
                    Some(zone),
                    serde_json::json!({
                        "grant_id": receipt.grant_id,
                        "tool": tool_name,
                        "duration_ms": receipt.duration_ms,
                        "redacted_secret_count": receipt.redacted_secret_count,
                        "truncated": receipt.truncated,
                    }),
                )
                .await;

            // Wake Zone A (`llm-worker`) so the agent can consume the verified receipt immediately.
            if let Some(aid) = agent_id
                && let Err(err) = app
                    .deps
                    .event_bus
                    .publish_control(WorkerControlSignal::WakeAgent { agent_id: aid })
                    .await
            {
                tracing::warn!(
                    zone,
                    agent_id = %aid,
                    error = %err,
                    "failed to publish WakeAgent signal after Zone B exec grant completion"
                );
            }
        }
        Err(err) if err.code == ErrorCode::Conflict => {
            // Already claimed or removed by another Zone B worker replica.
            tracing::debug!(zone, grant_id = %rec.id, error = %err, "Zone B grant skipped");
        }
        Err(err) => {
            // The application owns the claim and its terminal transition.
            // A database error before the claim must leave pending work intact.
            // A failure after a possible effect must never trigger execution again.
            if !matches!(
                app.deps.resources.get(KIND_EXEC_GRANT, &rec.id).await,
                Ok(Some(row)) if row.state.as_deref() == Some("rejected")
            ) {
                tracing::error!(zone, grant_id = %rec.id, error = %err, "Zone B execution could not be published");
                return;
            }
            tracing::warn!(
                zone,
                grant_id = %rec.id,
                tool = tool_name,
                error = %err,
                "Zone B rejecting unverified, expired, or malformed execution grant"
            );
            let tool_call_ref = rec
                .payload
                .get("tool_call_id")
                .or_else(|| rec.payload.pointer("/grant/tool_call_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .or_else(|| Some(rec.id.clone()));
            let _ = app
                .audit
                .record(
                    org_id,
                    project_id,
                    None,
                    AuditCategory::ContractBroker,
                    "exec_worker.grant_rejected",
                    tool_call_ref,
                    AuditOutcome::Denied,
                    Some(zone),
                    serde_json::json!({
                        "grant_id": rec.id,
                        "tool": tool_name,
                        "reason": err.message,
                    }),
                )
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Cli, LocalComposeOverrides, RuntimeRole, bootstrap_local_cli_workspace, compose_application,
    };
    use clap::Parser;
    use cobordum_domain::agent_config::ConfigSourceFormat;
    use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[test]
    fn non_worker_roles_cannot_start_execution_queues() {
        let (_stop, rx) = watch::channel(false);
        for role in [
            RuntimeRole::Api,
            RuntimeRole::Maintenance,
            RuntimeRole::AuditVerify,
        ] {
            assert!(WorkerTasks::new(role, rx.clone()).is_err());
        }
    }

    #[tokio::test]
    async fn queue_only_api_and_bounded_worker_visit_a_ready_agent_beyond_a_locked_page() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "model":"sample","message":{"role":"assistant","content":"finished"},
                "done":true,"done_reason":"stop","prompt_eval_count":10,"eval_count":2
            })))
            .expect(1)
            .mount(&server)
            .await;
        let cli = Cli::try_parse_from(["cobordum", "api"]).unwrap();
        let app = compose_application(
            &cli,
            RuntimeRole::Api,
            &LocalComposeOverrides {
                ephemeral: true,
                allow_insecure_dev_override: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (ctx, org, project) = bootstrap_local_cli_workspace(&app).await.unwrap();
        app.platform
            .create_model_provider_config(
                &ctx,
                org,
                "queue-test",
                ModelApiFormat::OllamaNative,
                ModelApiVariant::Default,
                &server.uri(),
                "none",
                None,
            )
            .await
            .unwrap();
        let config = app
            .agent_runtime
            .create_agent_config(
                &ctx,
                org,
                project,
                "instruction: Report\nmodel: {provider_config: queue-test, name: sample}",
                ConfigSourceFormat::Yaml,
            )
            .await
            .unwrap();
        let mut tail = None;
        // The first PAGE owners are busy on other workers. All of their
        // earlier input rows remain in the queue while the last agent runs.
        for n in 0..=PAGE {
            let (agent, summary) = app
                .agent_runtime
                .launch_agent(
                    &ctx,
                    org,
                    project,
                    config.id,
                    None,
                    Some(format!("agent-{n}")),
                    Some("test".to_owned()),
                    None,
                    false,
                )
                .await
                .unwrap();
            assert!(summary.is_none());
            if n < PAGE {
                app.deps
                    .events
                    .try_acquire_runtime_lock(agent.id, "peer", 90)
                    .await
                    .unwrap()
                    .unwrap();
            } else {
                tail = Some(agent.id);
            }
        }
        let tail = tail.unwrap();
        let (_stop, rx) = watch::channel(false);
        let mut worker = WorkerTasks::new(RuntimeRole::ExecSandbox, rx.clone()).unwrap();
        for _ in 0..3 {
            worker.poll(&app).await;
            assert!(worker.active.is_empty());
            assert!(worker.received.is_none());
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        let mut worker = WorkerTasks::new(RuntimeRole::LlmSandbox, rx).unwrap();
        for expected in [MAX_ACTIVE, MAX_ACTIVE, 1] {
            worker.poll(&app).await;
            assert_eq!(worker.active.len(), expected);
            worker.shutdown().await.unwrap();
            assert!(worker.active.is_empty());
        }
        assert!(worker.received.is_none());
        assert_eq!(
            app.agent_runtime
                .get_agent_internal(tail)
                .await
                .unwrap()
                .turn_counter,
            1
        );
        let pending = app
            .deps
            .resources
            .list_by_state_after(KIND_AGENT_INPUT, "received", None, PAGE + 1)
            .await
            .unwrap();
        assert_eq!(pending.len(), PAGE);
        assert!(
            pending
                .iter()
                .all(|r| r.parent_id.as_deref() != Some(&tail.encode()))
        );
    }
}
