//! Commands with a target always belong to one granted machine and one
//! registered session. Never reinterpret a failed remote offer as local work.
use super::*;
use crate::platform_service::{
    KIND_DAEMON_RUNTIME, KIND_MACHINE, KIND_MACHINE_GRANT, KIND_POOL_GRANT, active_runtime,
};
use cobordum_domain::machine::ProcessAction;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::{Value, json};

type ResultData = DomainResult<(String, Option<Value>, TaintLevel)>;

fn unavailable() -> DomainError {
    DomainError::new(
        ErrorCode::ServiceUnavailable,
        "no active daemon session for this machine",
    )
}

fn string<'a>(input: &'a Value, field: &str) -> DomainResult<Option<&'a str>> {
    input
        .get(field)
        .map(|v| {
            v.as_str()
                .ok_or_else(|| DomainError::validation(format!("{field} must be a string")))
        })
        .transpose()
}

fn number(input: &Value, field: &str, max: u64) -> DomainResult<Option<u64>> {
    input
        .get(field)
        .map(|v| {
            v.as_u64().filter(|n| *n <= max).ok_or_else(|| {
                DomainError::validation(format!("{field} must be between 0 and {max}"))
            })
        })
        .transpose()
}

fn process_id(input: &Value) -> DomainResult<PublicId> {
    PublicId::parse(
        IdKind::Process,
        string(input, "process_id")?
            .ok_or_else(|| DomainError::validation("process_id is required"))?,
    )
}

fn scoped_process(row: &StoredResource, agent: &AgentRecord) -> DomainResult<ProcessRecord> {
    let process: ProcessRecord = serde_json::from_value(row.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    if row.id != process.id.encode()
        || row.org_id.as_ref() != Some(&agent.org_id.encode())
        || row.project_id.as_ref() != Some(&agent.project_id.encode())
        || process.org_id != agent.org_id
        || process.project_id != agent.project_id
        || process.agent_id != agent.id
    {
        return Err(DomainError::not_found("process not found for agent"));
    }
    Ok(process)
}

pub(super) async fn lock_project(
    tx: &mut dyn ResourceWritePort,
    agent: &AgentRecord,
) -> DomainResult<()> {
    tx.lock(
        crate::auth_org_service::KIND_PROJECT,
        &agent.project_id.encode(),
    )
    .await?
    .filter(|r| {
        r.org_id.as_ref() == Some(&agent.org_id.encode()) && r.state.as_deref() == Some("active")
    })
    .ok_or_else(|| DomainError::not_found("active project not found"))?;
    // A concurrent archive or live config change can revoke an outstanding
    // machine allocation or process offer before the remote operation starts.
    tx.lock(KIND_AGENT, &agent.id.encode())
        .await?
        .filter(|row| {
            row.org_id.as_ref() == Some(&agent.org_id.encode())
                && row.project_id.as_ref() == Some(&agent.project_id.encode())
                && row.state.as_deref() == Some("active")
                && row.payload["current_config_id"] == agent.current_config_id.encode()
        })
        .ok_or_else(|| {
            DomainError::conflict("agent configuration changed before machine operation")
        })?;
    Ok(())
}

async fn session_for(
    tx: &mut dyn ResourceWritePort,
    agent: &AgentRecord,
    machine: &Machine,
    compiled: &CompiledAgentConfig,
) -> DomainResult<PublicId> {
    lock_project(tx, agent).await?;
    let mid = machine.id.encode();
    let pointer = tx
        .lock(KIND_DAEMON_RUNTIME, &mid)
        .await?
        .ok_or_else(unavailable)?;
    let runtime_id = active_runtime(&pointer, machine.id)?;
    let oid = agent.org_id.encode();
    let pid = agent.project_id.encode();
    let current = tx
        .lock(KIND_MACHINE, &mid)
        .await?
        .filter(|m| {
            m.org_id.as_ref() == Some(&oid)
                && m.state.as_deref() == Some("online")
                && m.project_id.as_ref().is_none_or(|id| id == &pid)
        })
        .ok_or_else(unavailable)?;
    if pointer.org_id.as_ref() != Some(&oid)
        || current.payload["id"] != mid
        || current.payload["org_id"] != oid
        || current.payload["kind"] != json!(machine.kind)
        || current.payload["status"] != "online"
        || current
            .payload
            .get("owner_agent_id")
            .is_some_and(|id| id != &agent.id.encode())
        || serde_json::from_value::<Machine>(current.payload.clone())
            .ok()
            .is_none_or(|record| {
                record.defaults != machine.defaults || record.allocation != machine.allocation
            })
        || current.payload["name"] != machine.name
        || current.payload.get("machine_pool_id")
            != machine.machine_pool_id.map(|id| json!(id)).as_ref()
    {
        return Err(DomainError::conflict("machine changed before dispatch"));
    }
    let (kind, target) = match machine.kind {
        MachineKind::Byo => (KIND_MACHINE_GRANT, mid),
        MachineKind::Pool => (
            KIND_POOL_GRANT,
            machine.machine_pool_id.ok_or_else(unavailable)?.encode(),
        ),
    };
    if kind == KIND_POOL_GRANT {
        let pool = tx
            .lock(crate::platform_service::KIND_MACHINE_POOL, &target)
            .await?
            .filter(|r| r.org_id.as_ref() == Some(&oid) && r.payload["id"] == target)
            .ok_or_else(unavailable)?;
        if !compiled
            .definition
            .machine_sources
            .iter()
            .flatten()
            .any(|source| {
                source
                    .machine_pool_name
                    .as_ref()
                    .is_some_and(|name| pool.payload["name"] == *name)
            })
        {
            return Err(DomainError::forbidden("machine pool is no longer attached"));
        }
    }
    let grant = tx
        .list(
            kind,
            ResourceFilter {
                org_id: Some(&oid),
                project_id: Some(&pid),
                parent_id: Some(&target),
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        .find(|r| r.state.as_deref() == Some("active") && r.payload["enabled"] != false)
        .ok_or_else(|| DomainError::forbidden("machine grant is unavailable"))?;
    if machine
        .allocation
        .is_some_and(|a| a.project_machine_pool_grant_id.encode() != grant.id)
    {
        return Err(DomainError::forbidden(
            "machine allocation is bound to an earlier grant",
        ));
    }
    tx.replace(&grant, &grant).await?;
    Ok(runtime_id)
}

fn process_row(process: &ProcessRecord) -> StoredResource {
    StoredResource {
        id: process.id.encode(),
        org_id: Some(process.org_id.encode()),
        project_id: Some(process.project_id.encode()),
        parent_id: Some(process.agent_id.encode()),
        kind: KIND_PROCESS.to_owned(),
        name: Some(process.command.chars().take(64).collect()),
        state: json!(process.state).as_str().map(str::to_owned),
        payload: json!(process),
        created_at: process.created_at,
        updated_at: process.updated_at,
        deleted_at: None,
    }
}

impl AgentRuntimeService {
    async fn process_row(&self, id: PublicId) -> DomainResult<StoredResource> {
        self.deps
            .resources
            .get(KIND_PROCESS, &id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("process not found"))
    }

    async fn process_target(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        requested: Option<PublicId>,
    ) -> DomainResult<Machine> {
        let machines = self.resolve_agent_granted_machines(agent, compiled).await?;
        let target = match requested {
            Some(id) => machines
                .into_iter()
                .find(|m| m.id == id)
                .ok_or_else(|| DomainError::forbidden("machine is not granted to this agent"))?,
            None => {
                let mut candidates = machines
                    .into_iter()
                    .filter(|m| m.status == MachineStatus::Online);
                let one = candidates.next().ok_or_else(unavailable)?;
                if candidates.next().is_some() {
                    return Err(DomainError::validation(
                        "specify machine_id when multiple machines are online",
                    ));
                }
                one
            }
        };
        if target.status != MachineStatus::Online {
            return Err(unavailable());
        }
        Ok(target)
    }

    pub(super) async fn run_process(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
        verified_grant: Option<(&ExecutionIntent, &ExecutionGrant)>,
    ) -> ResultData {
        let input = &tc.input;
        let command = string(input, "command")?
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| DomainError::validation("run_command requires a nonempty command"))?;
        let shell = string(input, "shell")?.unwrap_or("sh");
        if !matches!(
            shell,
            "default" | "sh" | "bash" | "zsh" | "pwsh" | "powershell" | "cmd"
        ) {
            return Err(DomainError::validation("unsupported shell"));
        }
        if string(input, "io_mode")?.is_some_and(|mode| mode != "pipe") {
            return Err(DomainError::validation("only pipe I/O is supported"));
        }
        let wait_ms = number(input, "wait_ms", 30_000)?;
        let cwd = string(input, "cwd")?.map(str::to_owned);
        let requested = string(input, "machine_id")?
            .map(|s| PublicId::parse(IdKind::Machine, s))
            .transpose()?;
        let remote = requested.is_some()
            || compiled
                .definition
                .machine_sources
                .as_ref()
                .is_some_and(|s| !s.is_empty());
        let target = if remote {
            Some(self.process_target(agent, compiled, requested).await?)
        } else if self.deps.config.allow_local_host_exec {
            None
        } else {
            return Err(DomainError::forbidden(
                "local host shell execution is disabled",
            ));
        };
        let now = self.deps.clock.now();
        let process_id = PublicId::new(IdKind::Process);
        let mut process = ProcessRecord {
            id: process_id,
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            machine_id: target
                .as_ref()
                .map_or_else(|| PublicId::new(IdKind::Machine), |m| m.id),
            state: ProcessState::Queued,
            command: command.to_owned(),
            cwd: cwd.clone(),
            exit_code: None,
            output_buffer: String::new(),
            created_at: now,
            updated_at: now,
        };
        if let Some(machine) = target {
            let pool_name = if let Some(id) = machine.machine_pool_id {
                self.deps
                    .resources
                    .get(crate::platform_service::KIND_MACHINE_POOL, &id.encode())
                    .await?
                    .filter(|r| r.org_id.as_ref() == Some(&agent.org_id.encode()))
                    .and_then(|r| r.name)
            } else {
                None
            };
            let source = compiled
                .definition
                .machine_sources
                .iter()
                .flatten()
                .find(|source| match machine.kind {
                    MachineKind::Byo => source.machine_name.as_ref() == Some(&machine.name),
                    MachineKind::Pool => {
                        pool_name.is_some() && source.machine_pool_name == pool_name
                    }
                })
                .ok_or_else(|| DomainError::forbidden("machine source is not attached"))?;
            let environment = self
                .machine_environment(agent, &machine.defaults, Some(source), true)
                .await?;
            process.cwd = cwd.or_else(|| environment.cwd.clone());
            let env = (!environment.values.is_empty()).then(|| json!(environment.values));
            let mut spec = json!({"command": command, "shell": shell});
            if let Some((intent, _)) = verified_grant {
                if intent.target_machine_id != Some(machine.id) {
                    return Err(DomainError::contract_violation(
                        "dual sandbox run_command requires a matching machine_id",
                    ));
                }
                if process.cwd.as_deref() != intent.arguments["cwd"].as_str() || env.is_some() {
                    return Err(DomainError::contract_violation(
                        "machine defaults would change the approved command environment or working directory",
                    ));
                }
                spec["execution_intent"] = json!(intent);
            }
            let offer = DaemonWsMessage::ProcessOffer {
                process_id,
                execution_spec: spec,
                cwd: process.cwd.clone(),
                env,
                wait_ms,
                timeout_seconds: 30,
                execution_grant: verified_grant.map(|(_, grant)| json!(grant)),
            };
            let mut tx = self.deps.resources.begin_resource_write().await?;
            let runtime = session_for(&mut *tx, agent, &machine, compiled).await?;
            environment.validate(&mut *tx, agent).await?;
            tx.lock(KIND_TOOL_CALL, &tc.id.encode())
                .await?
                .filter(|row| {
                    row.payload["agent_id"] == agent.id.encode()
                        && row.state.as_deref() == Some("running")
                })
                .ok_or_else(|| DomainError::conflict("tool no longer running"))?;
            let mut row = process_row(&process);
            row.payload["runtime_id"] = json!(runtime);
            if environment.contains_secrets() {
                row.payload["sensitive_output"] = json!(true);
            }
            // The tool itself is completed by the agent runtime. Only the
            // process, never an unrelated tool, is writable by the daemon.
            row.payload["source_tool_call_id"] = json!(tc.id);
            row.payload["source_turn_sequence"] = json!(agent.turn_counter);
            tx.insert(&row).await?;
            tx.commit().await?;
            if let Err(err) = self.send_to_daemon(machine.id, runtime, offer).await {
                self.deps
                    .resources
                    .soft_delete_if_unchanged(&row, self.deps.clock.now())
                    .await?;
                return Err(err);
            }
            // A cancellation after the commit can send its stop before the
            // offer. The daemon ignored that one, so send another.
            let running = self
                .deps
                .resources
                .get(KIND_TOOL_CALL, &tc.id.encode())
                .await?
                .is_some_and(|row| row.state.as_deref() == Some("running"));
            if !running {
                self.stop_processes(vec![super::lifecycle::Termination {
                    machine: machine.id,
                    runtime,
                    process: process_id,
                }])
                .await;
                return Err(DomainError::conflict("tool call canceled"));
            }
            let deadline = Instant::now() + Duration::from_millis(wait_ms.unwrap_or(1_000));
            // Only this wait stops on cancellation. The daemon owns the
            // process, and the cancel request terminates it separately.
            process = self
                .external_call(agent.id, tc.id, async {
                    while process.state.is_live() && Instant::now() < deadline {
                        tokio::time::sleep(
                            Duration::from_millis(25)
                                .min(deadline.saturating_duration_since(Instant::now())),
                        )
                        .await;
                        process = scoped_process(&self.process_row(process_id).await?, agent)?;
                    }
                    Ok(process)
                })
                .await?;
            if matches!(process.state, ProcessState::Failed | ProcessState::Unknown) {
                return Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    format!(
                        "process {process_id} ended with state {:?}; read_process contains its output",
                        process.state
                    ),
                ));
            }
        } else {
            // Dropping a local command kills its process group.
            let (code, output) = self
                .external_call(
                    agent.id,
                    tc.id,
                    self.deps.local_exec.run_command_with_cwd(
                        agent.id,
                        if shell == "default" { "sh" } else { shell },
                        command,
                        cwd.as_deref(),
                        30,
                    ),
                )
                .await?;
            process.exit_code = Some(code);
            process.state = if code == 0 {
                ProcessState::Exited
            } else {
                ProcessState::Failed
            };
            process.output_buffer = output;
            process.updated_at = self.deps.clock.now();
            self.deps.resources.upsert(process_row(&process)).await?;
        }
        let result = json!({"process_id": process.id, "machine_id": process.machine_id,
            "state": process.state, "exit_code": process.exit_code, "output": process.output_buffer});
        let text = if remote {
            result.to_string()
        } else {
            process.output_buffer
        };
        Ok((text, Some(result), TaintLevel::Untrusted))
    }

    pub(super) async fn read_process(
        &self,
        agent: &AgentRecord,
        tc: &ToolCallRecord,
    ) -> ResultData {
        let id = process_id(&tc.input)?;
        let offset = number(&tc.input, "offset_byte", usize::MAX as u64)?.unwrap_or(0) as usize;
        let watch = tc.name == "watch_process";
        let pattern = string(&tc.input, "pattern")?
            .map(regex::Regex::new)
            .transpose()
            .map_err(|e| DomainError::validation(format!("invalid watch_process regex: {e}")))?;
        let wait = if watch {
            Duration::from_secs(number(&tc.input, "timeout_seconds", 3_600)?.unwrap_or(0))
        } else {
            Duration::from_millis(number(&tc.input, "wait_ms", 30_000)?.unwrap_or(0))
        };
        let deadline = Instant::now() + wait;
        loop {
            let process = scoped_process(&self.process_row(id).await?, agent)?;
            let bytes = process.output_buffer.len();
            let start = process.output_buffer.ceil_char_boundary(offset.min(bytes));
            let tail = &process.output_buffer[start..];
            let matched = pattern
                .as_ref()
                .map_or(!tail.is_empty() || !process.state.is_live(), |p| {
                    p.is_match(tail)
                });
            if matched || !process.state.is_live() || Instant::now() >= deadline {
                let mut result = json!({"process_id": id, "state": process.state, "exit_code": process.exit_code,
                    "offset_byte": start, "next_offset_byte": bytes, "output": tail});
                if watch {
                    result["matched"] = json!(matched);
                }
                return Ok((result.to_string(), Some(result), TaintLevel::Untrusted));
            }
            tokio::time::sleep(
                Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    }

    pub(super) async fn control_process(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
    ) -> ResultData {
        let id = process_id(&tc.input)?;
        let row = self.process_row(id).await?;
        let process = scoped_process(&row, agent)?;
        let mut result = json!({"process_id": id, "state": process.state, "exit_code": process.exit_code, "dispatched": false});
        let action = if tc.name == "write_process" {
            let data = string(&tc.input, "data")?
                .ok_or_else(|| DomainError::validation("write_process requires data"))?;
            if process.state != ProcessState::Running {
                return Err(DomainError::conflict("process is not running"));
            }
            result["bytes_dispatched"] = json!(data.len());
            ProcessAction::WriteStdin(data.to_owned())
        } else {
            result["mode"] = tc.input["mode"].clone();
            let action = match string(&tc.input, "mode")? {
                Some("terminate") => ProcessAction::Terminate,
                Some("interrupt") => ProcessAction::Interrupt,
                _ => {
                    return Err(DomainError::validation(
                        "stop_process requires interrupt or terminate",
                    ));
                }
            };
            if process.state == ProcessState::Unknown {
                return Err(DomainError::conflict("process outcome is unknown"));
            }
            if !process.state.is_live() {
                return Ok((result.to_string(), Some(result), TaintLevel::Trusted));
            }
            action
        };
        let target = self
            .process_target(agent, compiled, Some(process.machine_id))
            .await?;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let runtime = session_for(&mut *tx, agent, &target, compiled).await?;
        if row.payload["runtime_id"] != runtime.encode() {
            return Err(DomainError::conflict(
                "process belongs to a previous daemon session",
            ));
        }
        // A control must never invalidate a concurrent exit report's process
        // snapshot. Allocate sequence numbers on a separate row under the
        // session lock, then publish the action and sequence in one commit.
        if tx.lock(KIND_PROCESS, &row.id).await?.as_ref() != Some(&row) {
            return Err(DomainError::conflict(
                "process changed before control dispatch",
            ));
        }
        let now = self.deps.clock.now();
        let kind = "process_action_sequence";
        let seq = if let Some(prior) = tx.lock(kind, &row.id).await? {
            let seq = prior
                .payload
                .as_i64()
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| DomainError::conflict("process action sequence exhausted"))?;
            let next = StoredResource {
                payload: json!(seq),
                updated_at: now,
                ..prior.clone()
            };
            tx.replace(&prior, &next).await?;
            seq
        } else {
            tx.insert(&StoredResource {
                kind: kind.into(),
                id: row.id.clone(),
                parent_id: Some(row.id.clone()),
                org_id: row.org_id.clone(),
                project_id: row.project_id.clone(),
                name: None,
                state: None,
                payload: json!(1),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
            1
        };
        let action_id = PublicId::new(IdKind::ProcessAction);
        let offer = action.offer(id, action_id, seq);
        let pending = StoredResource {
            kind: KIND_PROCESS_ACTION.into(),
            id: action_id.encode(),
            parent_id: Some(id.encode()),
            org_id: row.org_id,
            project_id: row.project_id,
            name: Some(tc.name.clone()),
            state: Some("queued".into()),
            payload: json!({"runtime_id": runtime, "seq": seq}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        tx.insert(&pending).await?;
        tx.commit().await?;
        if let Err(err) = self.send_to_daemon(target.id, runtime, offer).await {
            self.deps
                .resources
                .soft_delete_if_unchanged(&pending, self.deps.clock.now())
                .await?;
            return Err(err);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let record = self
                .deps
                .resources
                .get(KIND_PROCESS_ACTION, &pending.id)
                .await?
                .ok_or_else(unavailable)?;
            match record.state.as_deref() {
                Some("succeeded") => break,
                Some("failed") => {
                    return Err(DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        format!("daemon rejected process action {action_id}"),
                    ));
                }
                _ if Instant::now() >= deadline => {
                    return Err(DomainError::new(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "process action {action_id} was dispatched but its outcome is unknown"
                        ),
                    ));
                }
                _ => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
        result["action_id"] = json!(action_id);
        result["dispatched"] = json!(true);
        let current = scoped_process(&self.process_row(id).await?, agent)?;
        result["state"] = json!(current.state);
        result["exit_code"] = json!(current.exit_code);
        Ok((result.to_string(), Some(result), TaintLevel::Trusted))
    }
}
