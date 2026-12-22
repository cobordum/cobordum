//! Commit one WebSocket report and its session precondition together.
//! An action result never implies that the owning command has exited.
use super::*;
use serde_json::Value;

pub(super) async fn commit_session_changes(
    app: &Application,
    pointer: &StoredResource,
    mut changes: Vec<(Option<StoredResource>, StoredResource)>,
) -> DomainResult<()> {
    changes.push((Some(pointer.clone()), pointer.clone()));
    if !app.deps.resources.compare_and_write(changes).await? {
        return Err(DomainError::conflict(
            "duplicate report or changed runtime, process or tool",
        ));
    }
    Ok(())
}

pub(super) async fn handle_process_accept(
    app: &Application,
    machine_id: PublicId,
    pointer: &StoredResource,
    process_id: PublicId,
) -> DomainResult<()> {
    let (row, process) = load_owned_process(app, machine_id, pointer, process_id).await?;
    if !process.state.admits(ProcessState::Running) {
        return Err(DomainError::conflict("cannot accept a finished process"));
    }
    let mut next = row.clone();
    next.updated_at = app.deps.clock.now();
    next.payload["state"] = json!(ProcessState::Running);
    next.payload["updated_at"] = json!(next.updated_at);
    next.payload["runtime_id"] = pointer.payload["active_runtime_id"].clone();
    next.state = Some("running".into());
    commit_session_changes(app, pointer, vec![(Some(row), next)]).await?;
    let _ = app
        .audit
        .record(
            Some(process.org_id),
            Some(process.project_id),
            Some(machine_id),
            AuditCategory::MachineDaemon,
            "daemon.process_accepted",
            Some(process_id.encode()),
            AuditOutcome::Succeeded,
            Some("ws"),
            json!({"state": "running", "agent_id": process.agent_id}),
        )
        .await;
    Ok(())
}

async fn load_action(
    app: &Application,
    pointer: &StoredResource,
    process: &ProcessRecord,
    action_id: PublicId,
) -> DomainResult<StoredResource> {
    app.deps
        .resources
        .get(KIND_PROCESS_ACTION, &action_id.encode())
        .await?
        .filter(|action| {
            action_id.kind() == IdKind::ProcessAction
                && action.parent_id.as_ref() == Some(&process.id.encode())
                && action.org_id.as_ref() == Some(&process.org_id.encode())
                && action.project_id.as_ref() == Some(&process.project_id.encode())
                && action.payload["runtime_id"] == pointer.payload["active_runtime_id"]
        })
        .ok_or_else(|| DomainError::not_found("process action not found in this runtime"))
}

pub(super) async fn handle_action_accept(
    app: &Application,
    machine_id: PublicId,
    pointer: &StoredResource,
    process_id: PublicId,
    process_action_id: PublicId,
) -> DomainResult<(ProcessState, u64)> {
    let (_, process) = load_owned_process(app, machine_id, pointer, process_id).await?;
    let row = load_action(app, pointer, &process, process_action_id).await?;
    if row.state.as_deref() != Some("queued") {
        return Err(DomainError::conflict("action is not queued"));
    }
    let mut accepted = row.clone();
    accepted.state = Some("accepted".into());
    accepted.updated_at = app.deps.clock.now();
    commit_session_changes(app, pointer, vec![(Some(row), accepted)]).await?;
    let cursor = process.output_buffer.len() as u64;
    let _ = app.audit.record(
        Some(process.org_id), Some(process.project_id), Some(machine_id), AuditCategory::MachineDaemon,
        "daemon.action_accepted", Some(process_action_id.encode()), AuditOutcome::Succeeded, Some("ws"),
        json!({"process_id": process_id, "process_state": process.state, "output_cursor": cursor}),
    ).await;
    Ok((process.state, cursor))
}

fn extract_id(event: &Value, key: &str, kind: IdKind) -> DomainResult<PublicId> {
    let value = event[key]
        .as_str()
        .ok_or_else(|| DomainError::validation(format!("report requires {key}")))?;
    PublicId::parse(kind, value)
}

async fn finish_action(
    app: &Application,
    pointer: &StoredResource,
    process: &ProcessRecord,
    event: &Value,
    receipt: StoredResource,
) -> DomainResult<()> {
    let id = extract_id(event, "process_action_id", IdKind::ProcessAction)?;
    let row = load_action(app, pointer, process, id).await?;
    if row.state.as_deref() != Some("accepted") || event["seq"] != row.payload["seq"] {
        return Err(DomainError::conflict(
            "action must match the accepted offer",
        ));
    }
    let state = match event["state"].as_str() {
        Some("succeeded") if event["error"].is_null() => "succeeded",
        Some("failed") => "failed",
        _ => return Err(DomainError::validation("invalid action result")),
    };
    let mut finished = row.clone();
    finished.updated_at = app.deps.clock.now();
    finished.state = Some(state.into());
    finished.payload["error"] = event["error"].clone();
    commit_session_changes(app, pointer, vec![(None, receipt), (Some(row), finished)]).await?;
    let _ = app
        .audit
        .record(
            Some(process.org_id),
            Some(process.project_id),
            Some(process.machine_id),
            AuditCategory::MachineDaemon,
            "daemon.action_completed",
            Some(id.encode()),
            if state == "succeeded" {
                AuditOutcome::Succeeded
            } else {
                AuditOutcome::Failed
            },
            Some("ws"),
            json!({"process_id": process.id, "state": state, "seq": event["seq"]}),
        )
        .await;
    Ok(())
}

fn process_state(event: &Value, code: Option<i32>) -> DomainResult<ProcessState> {
    let status = event
        .get("status")
        .or_else(|| event.get("state"))
        .or_else(|| event.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let state = match status.as_str() {
        "queued" => ProcessState::Queued,
        "starting" => ProcessState::Starting,
        "running" | "output" | "process_output" => ProcessState::Running,
        "exited" | "completed" | "done" if code.is_some() => ProcessState::Exited,
        "failed" | "error" | "timed_out" | "denied" => ProcessState::Failed,
        "killed" | "canceled" | "cancelled" | "terminated" => ProcessState::Killed,
        "process_finished" | "" if code.is_some() => ProcessState::Exited,
        "" if ["output", "stdout", "stderr"]
            .iter()
            .any(|key| event[*key].is_string()) =>
        {
            ProcessState::Running
        }
        _ => {
            return Err(DomainError::validation(
                "invalid process report state or missing exit code",
            ));
        }
    };
    if (state.is_live() && code.is_some())
        || (event["kind"] == "process_finished" && state.is_live())
    {
        return Err(DomainError::validation("inconsistent live process report"));
    }
    Ok(state)
}

pub(super) async fn handle_process_report(
    app: &Application,
    machine_id: PublicId,
    pointer: &StoredResource,
    report_id: uuid::Uuid,
    event: &Value,
) -> DomainResult<()> {
    let id = extract_id(event, "process_id", IdKind::Process)?;
    let (row, mut process) = load_owned_process(app, machine_id, pointer, id).await?;
    let now = app.deps.clock.now();
    // Insert-once receipt prevents a replayed output frame from being appended
    // twice. It contains no copy of potentially sensitive command output.
    let receipt = StoredResource {
        id: format!("{id}:{report_id}"),
        org_id: row.org_id.clone(),
        project_id: row.project_id.clone(),
        parent_id: Some(row.id.clone()),
        kind: "daemon_process_report".into(),
        name: None,
        state: Some("committed".into()),
        payload: Value::Null,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    if event["kind"] == "action_completed" {
        return finish_action(app, pointer, &process, event, receipt).await;
    }
    if event.get("process_action_id").is_some() {
        return Err(DomainError::validation(
            "action report requires action_completed",
        ));
    }
    let exit_code = event
        .get("exit_code")
        .filter(|v| !v.is_null())
        .map(|code| serde_json::from_value::<i32>(code.clone()))
        .transpose()
        .map_err(|_| DomainError::validation("invalid exit code"))?;
    let state = process_state(event, exit_code)?;
    if !process.state.admits(state) {
        return Err(DomainError::conflict("invalid process transition"));
    }
    let mut chunk = String::new();
    for field in ["output", "stdout", "stderr"] {
        if let Some(value) = event.get(field) {
            let text = value
                .as_str()
                .ok_or_else(|| DomainError::validation("output must be a string"))?;
            if field == "stderr" && !chunk.is_empty() && !text.is_empty() {
                chunk.push('\n');
            }
            chunk.push_str(text);
        }
    }
    // No durable copy of injected secrets or their fragments. A remote
    // process can split output across arbitrary frames or transform a value.
    if row.payload["sensitive_output"] == true && !chunk.is_empty() {
        process.output_buffer = "[output withheld for secret environment]".to_owned();
    } else {
        append_bounded_output(&mut process.output_buffer, &chunk);
    }
    let mut next = row.clone();
    next.state = Some(process_state_str(state).into());
    next.updated_at = now;
    next.payload["runtime_id"] = pointer.payload["active_runtime_id"].clone();
    next.payload["updated_at"] = json!(now);
    next.payload["state"] = json!(state);
    next.payload["exit_code"] = json!(exit_code);
    next.payload["output_buffer"] = json!(process.output_buffer);
    let mut changes = vec![(None, receipt)];
    let mut publish = None;
    if event.get("tool_call_id").is_some() {
        let tc_id = extract_id(event, "tool_call_id", IdKind::ToolCall)?;
        let (before, mut tc) =
            load_owned_non_terminal_tool_call(app, &row, &process, tc_id).await?;
        let mut after = before.clone();
        if !state.is_live() {
            tc.state = ToolCallState::Completed;
            tc.outcome = Some(match (state, exit_code) {
                (ProcessState::Exited, Some(0)) => ToolCallOutcome::Succeeded,
                (ProcessState::Killed, _) => ToolCallOutcome::Canceled,
                _ => ToolCallOutcome::Failed,
            });
            tc.output_text = Some(process.output_buffer);
            tc.completed_at = Some(now);
            after.state = Some(tc.state.as_str().to_owned());
            after.payload = json!(tc);
            after.updated_at = now;
            publish = Some(tc);
        }
        changes.push((Some(before), after));
    }
    changes.push((Some(row), next));
    commit_session_changes(app, pointer, changes).await?;
    if let Some(tc) = publish {
        publish_tool_update(app, tc).await;
    }
    let _ = app.audit.record(
        Some(process.org_id), Some(process.project_id), Some(machine_id), AuditCategory::MachineDaemon,
        "daemon.process_report", Some(id.encode()), AuditOutcome::Succeeded, Some("ws"),
        json!({"report_id": report_id, "status": state, "exit_code": exit_code, "agent_id": process.agent_id}),
    ).await;
    Ok(())
}

pub(super) async fn publish_tool_update(app: &Application, tc: ToolCallRecord) {
    let root = app
        .agent_runtime
        .get_agent_internal(tc.agent_id)
        .await
        .map_or(tc.agent_id, |a| a.root_agent_id);
    let update = SseStreamEvent::ToolCallUpdate(ToolCallUpdateEvent {
        org_id: tc.org_id,
        project_id: tc.project_id,
        agent_id: tc.agent_id,
        agent_profile_id: None,
        parent_agent_id: None,
        root_agent_id: root,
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
        .publish_agent_stream(root, update.clone())
        .await;
    if tc.agent_id != root {
        let _ = app
            .deps
            .event_bus
            .publish_agent_stream(tc.agent_id, update)
            .await;
    }
}
