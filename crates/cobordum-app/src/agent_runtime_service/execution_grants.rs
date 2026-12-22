//! Durable handoff between a reasoning worker and an execution worker.
//! Claiming work, performing the effect and publishing its receipt are
//! distinct operations. Only the first and last are database transactions.
use super::*;

#[derive(Deserialize)]
struct QueuedGrant {
    grant: ExecutionGrant,
    contract: SandboxContract,
    intent: ExecutionIntent,
}

#[derive(Deserialize, Serialize)]
pub(super) struct ReceiptRecord {
    pub receipt: ExecutionResultReceipt,
    observed_taint: TaintLevel,
    #[serde(default)]
    triggered_guardrails: Vec<String>,
    #[serde(default)]
    denied: bool,
    // These bytes are staged by the producer. A receiving worker only gets
    // a signed preview and the IDs of already committed artifacts.
    #[serde(skip)]
    spill: Option<tool_outputs::PendingArtifact>,
}

/// The time limit a tool call asks for, plus a margin to publish.
pub(super) fn declared_time(tool_name: &str, arguments: &serde_json::Value) -> Duration {
    let seconds = |default| {
        arguments
            .get("timeout_seconds")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(default)
    };
    let declared = match tool_name {
        "web_fetch" => seconds(30).min(120),
        "watch_process" => seconds(0).min(3_600),
        _ => 30,
    };
    Duration::from_secs(declared + 30)
}

/// How long Zone A waits for a receipt.
struct ReceiptWait {
    deadline: Instant,
    claimed: bool,
}

impl ReceiptWait {
    /// Bounds the time a grant can stay pending when no worker serves Zone B.
    const CLAIM: Duration = Duration::from_secs(60);

    fn new(now: Instant) -> Self {
        Self {
            deadline: now + Self::CLAIM,
            claimed: false,
        }
    }

    /// Time in the queue must not count against the tool. A tool that takes
    /// its own time limit gets that long, plus a margin to publish. This is
    /// also the longest a turn waits for a worker that died after claiming.
    fn claimed(&mut self, now: Instant, intent: &ExecutionIntent) {
        if std::mem::replace(&mut self.claimed, true) {
            return;
        }
        self.deadline = now + declared_time(&intent.tool_name, &intent.arguments);
    }

    /// A grant that could not be recalled was claimed or finished after the
    /// last look at its state. Look again unless its own time already ended.
    fn look_again(&self, now: Instant, recalled: bool) -> bool {
        !recalled && !self.claimed && now >= self.deadline
    }
}

impl QueuedGrant {
    fn decode(row: &StoredResource) -> DomainResult<Self> {
        let request = Self::deserialize(&row.payload)
            .map_err(|_| DomainError::contract_violation("malformed execution grant record"))?;
        let contract = &request.contract;
        if row.id != request.grant.grant_id.to_string()
            || row.org_id != Some(contract.org_id.encode())
            || row.project_id != Some(contract.project_id.encode())
            || row.parent_id != Some(contract.agent_id.encode())
            || row.name.as_deref() != Some(request.grant.tool_name.as_str())
        {
            return Err(DomainError::contract_violation(
                "execution grant record does not match its contract",
            ));
        }
        Ok(request)
    }

    fn matches_tool(&self, row: &StoredResource) -> bool {
        row.org_id == Some(self.contract.org_id.encode())
            && row.project_id == Some(self.contract.project_id.encode())
            && row.parent_id == Some(self.contract.agent_id.encode())
            && row.state.as_deref() == Some("running")
            && ToolCallRecord::deserialize(&row.payload).is_ok_and(|tc| {
                tc.id == self.intent.tool_call_id
                    && tc.agent_id == self.contract.agent_id
                    && tc.org_id == self.contract.org_id
                    && tc.project_id == self.contract.project_id
                    && tc.turn_id == self.intent.turn_id
                    && tc.name == self.intent.tool_name
                    && tc.input == self.intent.arguments
                    && tc.state == ToolCallState::Running
                    && tc.outcome.is_none()
            })
    }
}

impl AgentRuntimeService {
    /// Admit a new grant once. Existing cancellation or completion is final.
    pub(super) async fn dispatch_and_await_zone_b_receipt(
        &self,
        agent: &AgentRecord,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<ReceiptRecord> {
        let now = self.deps.clock.now();
        let grant_id_s = grant.grant_id.to_string();
        let pending = StoredResource {
            id: grant_id_s.clone(),
            org_id: Some(agent.org_id.encode()),
            project_id: Some(agent.project_id.encode()),
            parent_id: Some(agent.id.encode()),
            kind: KIND_EXEC_GRANT.to_owned(),
            name: Some(grant.tool_name.clone()),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "grant": grant,
                "contract": contract,
                "intent": intent,
                "org_id": agent.org_id.encode(),
                "project_id": agent.project_id.encode(),
                "agent_id": agent.id.encode(),
                "turn_id": intent.turn_id.encode(),
                "tool_call_id": intent.tool_call_id.encode(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let store = &self.deps.resources;
        if !store.compare_and_write(vec![(None, pending)]).await? {
            return Err(DomainError::conflict("execution grant already exists"));
        }
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::WakeAgent { agent_id: agent.id })
            .await;

        let mut wait = ReceiptWait::new(Instant::now());
        let mut next_state_check = Instant::now();
        loop {
            let receipt = store.get(KIND_EXEC_RECEIPT, &grant_id_s).await?;
            // During a long tool invocation poll the large grant payload less
            // often. A rejection must not leave the caller waiting for 60s.
            if receipt.is_some() || Instant::now() >= next_state_check {
                next_state_check = Instant::now() + Duration::from_millis(500);
                let current = store
                    .get(KIND_EXEC_GRANT, &grant_id_s)
                    .await?
                    .ok_or_else(|| DomainError::conflict("execution grant disappeared"))?;
                match current.state.as_deref() {
                    Some("completed") => {
                        // Completion may have committed between the two reads.
                        let row = match receipt {
                            Some(row) => row,
                            None => store
                                .get(KIND_EXEC_RECEIPT, &grant_id_s)
                                .await?
                                .ok_or_else(|| {
                                    DomainError::internal("completed execution has no receipt")
                                })?,
                        };
                        if row.org_id != Some(agent.org_id.encode())
                            || row.project_id != Some(agent.project_id.encode())
                            || row.parent_id != Some(agent.id.encode())
                            || row.state.as_deref() != Some("completed")
                            || row.name.as_deref() != Some(grant.tool_name.as_str())
                        {
                            return Err(DomainError::contract_violation(
                                "execution receipt scope changed",
                            ));
                        }
                        let result = ReceiptRecord::deserialize(&row.payload)
                            .map_err(|_| DomainError::internal("malformed execution receipt"))?;
                        return Ok(result);
                    }
                    Some("rejected") => {
                        return Err(DomainError::contract_violation(
                            "Zone B rejected the execution grant",
                        ));
                    }
                    Some("pending") => {}
                    Some("running") => wait.claimed(Instant::now(), intent),
                    _ => {
                        return Err(DomainError::new(
                            ErrorCode::StateTransitionConflict,
                            "execution grant is no longer active",
                        ));
                    }
                }
            }

            let failure = if Instant::now() >= wait.deadline {
                DomainError::new(
                    ErrorCode::ServiceUnavailable,
                    "timed out waiting for Zone B execution receipt",
                )
            } else {
                tokio::select! {
                    biased;
                    () = wait_for_cancel_signal(cancel_rx) => DomainError::new(
                        ErrorCode::StateTransitionConflict,
                        "agent turn was canceled while awaiting Zone B receipt",
                    ),
                    () = tokio::time::sleep(Duration::from_millis(50)) => continue,
                }
            };
            // Only a pending grant can be recalled. Once claimed, an external
            // effect may already be in progress and the worker owns its result.
            let recalled = store
                .transition_state(
                    KIND_EXEC_GRANT,
                    &grant_id_s,
                    "pending",
                    "canceled",
                    self.deps.clock.now(),
                )
                .await?;
            if failure.code == ErrorCode::ServiceUnavailable
                && wait.look_again(Instant::now(), recalled)
            {
                next_state_check = Instant::now();
                continue;
            }
            return Err(failure);
        }
    }

    pub(super) async fn execute_with_grant_internal(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
    ) -> DomainResult<ReceiptRecord> {
        // Zone B verifies PQC Ed25519 + ML-DSA-65 signature & bounds BEFORE executing!
        self.contract_broker
            .verify_grant_in_exec_sandbox(contract, intent, grant)?;

        let agent = self.get_agent_internal(intent.agent_id).await?;
        if agent.state != AgentState::Active
            || agent.org_id != contract.org_id
            || agent.project_id != contract.project_id
        {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "execution grant requires an active agent in the original project",
            ));
        }
        // App C1: Always load the exact config_id attested in the contract (NOT mutable current_config_id!)
        let cfg = self.get_agent_config(contract.config_id).await?;

        // App C1: Re-populate exec_only secret redactions locally in Zone B before sealing receipt!
        let mut local_contract = contract.clone();
        local_contract.exec_only_secret_redactions = self
            .collect_exec_only_secret_redactions(&agent, &cfg.compiled)
            .await;

        let tc = ToolCallRecord {
            id: intent.tool_call_id,
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            turn_id: intent.turn_id,
            provider_call_id: intent.tool_call_id.encode(),
            caller: ToolCallCaller::Model,
            tool_type: if intent.tool_name.starts_with("mcp__") {
                ToolCallType::Mcp
            } else {
                ToolCallType::BuiltIn
            },
            name: intent.tool_name.clone(),
            input: intent.arguments.clone(),
            taint: intent.taint,
            state: ToolCallState::Running,
            outcome: None,
            output_text: None,
            structured_data: None,
            created_at: self.deps.clock.now(),
            completed_at: None,
        };
        let t0 = Instant::now();
        let raw = self
            .dispatch_builtin_or_mcp_tool(
                &agent,
                &cfg.compiled,
                &tc,
                intent.taint,
                Some((intent, grant)),
            )
            .await;
        let dur = t0.elapsed().as_millis() as u64;
        self.prepare_receipt(&local_contract, grant, intent.taint, raw, dur)
    }

    fn prepare_receipt(
        &self,
        contract: &SandboxContract,
        grant: &ExecutionGrant,
        taint: TaintLevel,
        raw: tool_outputs::RawToolResult,
        elapsed: u64,
    ) -> DomainResult<ReceiptRecord> {
        let (outcome, text, structured, observed) = match raw {
            Ok((text, structured, observed)) => {
                (ToolCallOutcome::Succeeded, text, structured, observed)
            }
            Err(err) => (
                ToolCallOutcome::Failed,
                err.message,
                None,
                TaintLevel::Trusted,
            ),
        };
        let (text, structured, removed) =
            ContractBrokerService::redact_output(contract, &text, structured);
        let checked = ToolOutput::checked(
            &self.deps.config.default_guardrails,
            outcome,
            text,
            structured,
            taint.join(observed),
            contract.max_result_bytes,
        );
        let artifacts = checked.spill.iter().map(|a| a.id).collect();
        let receipt = self.contract_broker.seal_redacted_receipt(
            contract,
            grant,
            checked.outcome == ToolCallOutcome::Succeeded,
            checked.text,
            checked.structured,
            artifacts,
            elapsed,
            removed,
            checked.spill.is_some(),
        )?;
        Ok(ReceiptRecord {
            receipt,
            observed_taint: checked.taint,
            triggered_guardrails: checked.triggered,
            denied: checked.outcome == ToolCallOutcome::Denied,
            spill: checked.spill,
        })
    }

    /// The same grant verification and output policy apply after a human
    /// approval and on an immediately authorized tool.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_granted_tool(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<ToolOutput> {
        use cobordum_ports::sandbox_zone::ContractBrokerPort as _;
        let result = if self.deps.config.remote_exec_zone_b {
            match self
                .dispatch_and_await_zone_b_receipt(agent, contract, intent, grant, cancel_rx)
                .await
            {
                Ok(result) => result,
                Err(err) => return Ok(self.direct_output(Err(err), intent.taint)),
            }
        } else {
            self.contract_broker
                .verify_grant_in_exec_sandbox(contract, intent, grant)?;
            let t0 = Instant::now();
            let raw = self
                .dispatch_builtin_or_mcp_tool(
                    agent,
                    compiled,
                    tc,
                    intent.taint,
                    Some((intent, grant)),
                )
                .await;
            self.prepare_receipt(
                contract,
                grant,
                intent.taint,
                raw,
                t0.elapsed().as_millis() as u64,
            )?
        };
        let receipt = result.receipt;
        self.contract_broker.verify_receipt(grant, &receipt).await?;
        let outcome = if result.denied {
            ToolCallOutcome::Denied
        } else if receipt.succeeded {
            ToolCallOutcome::Succeeded
        } else {
            ToolCallOutcome::Failed
        };
        // Check the receiving worker's own policy too, including legacy
        // receipts written before the producer enforced the full budget.
        let mut output = ToolOutput::checked(
            &self.deps.config.default_guardrails,
            outcome,
            receipt.output_text,
            receipt.structured_data,
            intent.taint.join(result.observed_taint),
            contract.max_result_bytes,
        );
        if output.outcome != ToolCallOutcome::Denied && result.spill.is_some() {
            output.spill = result.spill;
        }
        for rule in result.triggered_guardrails {
            if !output.triggered.contains(&rule) {
                output.triggered.push(rule);
            }
        }
        Ok(output)
    }

    async fn stage_receipt_artifact(
        &self,
        tx: &mut dyn cobordum_ports::storage::ResourceWritePort,
        contract: &SandboxContract,
        tool: &str,
        spill: tool_outputs::PendingArtifact,
    ) -> DomainResult<()> {
        let owner = tx
            .lock(KIND_AGENT, &contract.agent_id.encode())
            .await?
            .filter(|r| configuration::in_project(r, contract.org_id, contract.project_id))
            .ok_or_else(|| DomainError::not_found("execution grant owner not found"))?;
        let agent: AgentRecord = configuration::decode(&owner)?;
        if agent.id != contract.agent_id || agent.state != AgentState::Active {
            return Err(DomainError::conflict("execution grant owner is inactive"));
        }
        spill.stage(self, tx, &agent, tool).await
    }

    pub(super) async fn publish_standalone_receipt(
        &self,
        contract: &SandboxContract,
        grant: &ExecutionGrant,
        result: ReceiptRecord,
    ) -> DomainResult<ExecutionResultReceipt> {
        if let Some(spill) = result.spill {
            let mut tx = self.deps.resources.begin_resource_write().await?;
            self.stage_receipt_artifact(&mut *tx, contract, &grant.tool_name, spill)
                .await?;
            tx.commit().await?;
        }
        Ok(result.receipt)
    }

    /// Lock the grant and the originating tool in the same transaction. A
    /// canceled call cannot be started later by a delayed worker. No model or
    /// tool invocation takes place while these locks are held.
    async fn claim_execution_grant(&self, id: &str) -> DomainResult<(StoredResource, QueuedGrant)> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let prior = tx
            .lock(KIND_EXEC_GRANT, id)
            .await?
            .filter(|r| r.state.as_deref() == Some("pending"))
            .ok_or_else(|| DomainError::conflict("execution grant already claimed or canceled"))?;
        let request = match QueuedGrant::decode(&prior) {
            Err(error) => Err(error),
            Ok(grant) => {
                if tx.lock(KIND_EXEC_RECEIPT, id).await?.is_some() {
                    Err(DomainError::contract_violation(
                        "execution receipt already exists",
                    ))
                } else if !tx
                    .lock(KIND_TOOL_CALL, &grant.intent.tool_call_id.encode())
                    .await?
                    .is_some_and(|row| grant.matches_tool(&row))
                {
                    Err(DomainError::new(
                        ErrorCode::StateTransitionConflict,
                        "execution grant has no matching running tool",
                    ))
                } else {
                    Ok(grant)
                }
            }
        };
        let mut claimed = prior.clone();
        claimed.state = Some(
            if request.is_ok() {
                "running"
            } else {
                "rejected"
            }
            .to_owned(),
        );
        claimed.updated_at = self.deps.clock.now();
        tx.replace(&prior, &claimed).await?;
        tx.commit().await?;
        Ok((claimed, request?))
    }

    pub async fn execute_pending_zone_b_grant(
        &self,
        grant_record_id: &str,
    ) -> DomainResult<ExecutionResultReceipt> {
        let (claimed, request) = self.claim_execution_grant(grant_record_id).await?;
        let result = self
            .execute_with_grant_internal(&request.contract, &request.intent, &request.grant)
            .await;
        let mut finished = claimed.clone();
        finished.updated_at = self.deps.clock.now();
        let store = &self.deps.resources;
        let mut result = match result {
            Ok(outcome) => outcome,
            Err(error) => {
                finished.state = Some("rejected".to_owned());
                if !store
                    .compare_and_write(vec![(Some(claimed), finished)])
                    .await?
                {
                    return Err(DomainError::conflict(
                        "execution grant changed before rejection",
                    ));
                }
                return Err(error);
            }
        };
        finished.state = Some("completed".to_owned());
        let published = StoredResource {
            kind: KIND_EXEC_RECEIPT.to_owned(),
            created_at: finished.updated_at,
            payload: configuration::encode(&result)?,
            ..finished.clone()
        };
        // Neither the receipt nor completion can become visible alone. A stale
        // claim or an existing receipt rolls back both writes. Do not retry
        // execution when publication fails after a possible external effect.
        let mut tx = store.begin_resource_write().await?;
        if let Some(spill) = result.spill.take() {
            self.stage_receipt_artifact(
                &mut *tx,
                &request.contract,
                &request.grant.tool_name,
                spill,
            )
            .await?;
        }
        if tx.lock(KIND_EXEC_GRANT, grant_record_id).await?.as_ref() != Some(&claimed)
            || tx.lock(KIND_EXEC_RECEIPT, grant_record_id).await?.is_some()
        {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "execution grant or receipt changed before publication",
            ));
        }
        tx.replace(&claimed, &finished).await?;
        tx.insert(&published).await?;
        tx.commit().await?;
        Ok(result.receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(tool: &str, arguments: serde_json::Value) -> ExecutionIntent {
        ExecutionIntent {
            intent_id: Uuid::nil(),
            tool_call_id: PublicId::new(IdKind::ToolCall),
            agent_id: PublicId::new(IdKind::Agent),
            turn_id: PublicId::new(IdKind::AgentTurn),
            tool_name: tool.to_owned(),
            capability: capability_for_tool(tool),
            arguments,
            target_machine_id: None,
            target_memory_store: None,
            taint: TaintLevel::Trusted,
            idempotency_key: String::new(),
            issued_at: DateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn a_claimed_grant_gets_the_time_its_tool_declares() {
        let queued = Instant::now();
        // A grant can be claimed at the very end of its time in the queue.
        let claimed = queued + Duration::from_secs(59);
        for (tool, arguments, allowed) in [
            ("web_fetch", serde_json::json!({"timeout_seconds":120}), 150),
            ("web_fetch", serde_json::json!({}), 60),
            (
                "watch_process",
                serde_json::json!({"timeout_seconds":3600}),
                3_630,
            ),
            (
                "watch_process",
                serde_json::json!({"timeout_seconds":u64::MAX}),
                3_630,
            ),
            (
                "run_command",
                serde_json::json!({"timeout_seconds":900}),
                60,
            ),
        ] {
            let intent = intent(tool, arguments);
            let mut wait = ReceiptWait::new(queued);
            assert_eq!(wait.deadline, queued + Duration::from_secs(60));
            // Claimed between the last look and the deadline.
            assert!(wait.look_again(wait.deadline, false));
            assert!(!wait.look_again(wait.deadline, true));
            wait.claimed(claimed, &intent);
            let deadline = claimed + Duration::from_secs(allowed);
            assert_eq!(wait.deadline, deadline, "{tool}");
            // Later polls see the same claim and must not extend it again.
            wait.claimed(claimed + Duration::from_secs(30), &intent);
            assert_eq!(wait.deadline, deadline, "{tool}");
            assert!(!wait.look_again(deadline, false));
        }
    }
}
