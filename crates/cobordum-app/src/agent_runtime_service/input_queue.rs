//! Admission and dispatch are separate. A retry can recover a stored input even
//! after it has left the queue, but only the first insert schedules a turn.
use super::*;
use crate::auth_org_service::stage_actor;
use cobordum_domain::identity::ExternalActorParams;
use cobordum_domain::rbac::PrincipalKind;
use cobordum_ports::storage::ResourceWritePort;

/// Identity and conversation position chosen by a blueprint. A different
/// turn can finish between claiming a gate and dispatching its next stage.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TurnExpectation<'a> {
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub config_id: PublicId,
    pub profile_id: PublicId,
    pub provider_target: &'a FactoryProviderTarget,
    pub sandbox_mode: SandboxIsolationMode,
    pub turn_counter: i64,
}

/// One authenticated submission. Actor attribution is part of the same
/// transaction as queue insertion and any requested interaction cancellations.
pub struct InputSubmission {
    pub blocks: Vec<ContentBlock>,
    pub delivery_mode: AgentInputDeliveryMode,
    pub idempotency_key: Option<String>,
    pub execute_synchronously: bool,
    pub scheduled_for: Option<DateTime<Utc>>,
    pub cancel_open_interactions: bool,
    pub actor: Option<ExternalActorParams>,
    pub trace_parent: Option<cobordum_domain::webhook::TraceParent>,
}

impl std::fmt::Debug for InputSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputSubmission")
            .field("block_count", &self.blocks.len())
            .field("delivery_mode", &self.delivery_mode)
            .field("scheduled_for", &self.scheduled_for)
            .field("has_external_actor", &self.actor.is_some())
            .finish_non_exhaustive()
    }
}

impl AgentRuntimeService {
    #[allow(clippy::too_many_arguments)]
    pub async fn send_input(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        idempotency_key: Option<String>,
        execute_synchronously: bool,
    ) -> DomainResult<(AgentInputRecord, Option<TurnRunSummary>)> {
        let (input, summary, _) = self
            .send_input_with_options(
                ctx,
                org_id,
                project_id,
                agent_id,
                blocks,
                delivery_mode,
                idempotency_key,
                execute_synchronously,
                None,
                false,
            )
            .await?;
        Ok((input, summary))
    }

    /// The final return value distinguishes an insert from an idempotent replay.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_input_with_options(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        idempotency_key: Option<String>,
        execute_synchronously: bool,
        scheduled_for: Option<DateTime<Utc>>,
        cancel_open_interactions: bool,
    ) -> DomainResult<(AgentInputRecord, Option<TurnRunSummary>, bool)> {
        self.submit_input(
            ctx,
            org_id,
            project_id,
            agent_id,
            InputSubmission {
                blocks,
                delivery_mode,
                idempotency_key,
                execute_synchronously,
                scheduled_for,
                cancel_open_interactions,
                actor: None,
                trace_parent: None,
            },
        )
        .await
    }

    pub async fn submit_input(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        submission: InputSubmission,
    ) -> DomainResult<(AgentInputRecord, Option<TurnRunSummary>, bool)> {
        let InputSubmission {
            blocks,
            delivery_mode,
            idempotency_key,
            execute_synchronously,
            scheduled_for,
            cancel_open_interactions,
            actor,
            trace_parent,
        } = submission;
        if let Some(params) = &actor {
            if ctx.principal_kind != PrincipalKind::OrgApiKey {
                return Err(DomainError::validation(
                    "only an organization key may supply an external actor",
                ));
            }
            params.validate()?;
        }
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        self.get_agent(ctx, org_id, project_id, agent_id).await?;
        if cancel_open_interactions
            && (delivery_mode != AgentInputDeliveryMode::Steering || scheduled_for.is_some())
        {
            return Err(DomainError::validation(
                "cancel_open_interactions requires unscheduled steering input",
            ));
        }
        let now = self.deps.clock.now();
        if scheduled_for.is_some_and(|t| t > now + chrono::Duration::days(90)) {
            return Err(DomainError::validation(
                "scheduled_for must be in the future and at most 90 days away",
            ));
        }
        let input_lock = self.get_input_lock(agent_id).await;
        let (mut input, inserted, paused) = {
            let _guard = input_lock.lock().await;
            let agent = self.get_agent_internal(agent_id).await?;
            let input = self.content_input(
                &agent,
                blocks,
                delivery_mode,
                (actor.is_none()
                    && matches!(
                        ctx.principal_kind,
                        PrincipalKind::User | PrincipalKind::OrgApiKey
                    ))
                .then_some(ctx.principal_id),
                idempotency_key,
                scheduled_for,
                if actor.is_some() {
                    TaintLevel::Untrusted
                } else {
                    TaintLevel::Trusted
                },
            )?;
            let (input, inserted) = self
                .insert_input(&agent, input, cancel_open_interactions, actor, trace_parent)
                .await?;
            (
                input,
                inserted,
                agent.activity_state == AgentActivityState::WaitingOnInteraction,
            )
        };
        let mut summary = None;
        if inserted && input.state == AgentInputState::Received && !paused {
            if execute_synchronously {
                if let Some(head) = self.next_runnable_input(agent_id).await? {
                    if head.id == input.id {
                        summary = self.try_inline_turn(agent_id, input.clone()).await?;
                        if summary.is_none() {
                            // The message is saved and runs after the current
                            // turn. An error would make the client send it twice.
                            self.dispatch_async(input.clone()).await;
                            if let Some(row) = self
                                .deps
                                .resources
                                .get(KIND_AGENT_INPUT, &input.id.encode())
                                .await?
                            {
                                input = configuration::decode(&row)?;
                            }
                        }
                    } else {
                        self.dispatch_async(head).await;
                    }
                }
            } else {
                self.dispatch_async(input.clone()).await;
            }
        }
        Ok((input, summary, inserted))
    }

    pub async fn promote_queued_input(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        input_id: PublicId,
        cancel_open_interactions: bool,
    ) -> DomainResult<AgentInputRecord> {
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        let input_lock = self.get_input_lock(agent_id).await;
        let (agent, input, response) = {
            let _guard = input_lock.lock().await;
            let agent = self.get_agent(ctx, org_id, project_id, agent_id).await?;
            if agent.state != AgentState::Active {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot promote input on an archived agent",
                ));
            }
            let mut cancellations = if cancel_open_interactions {
                self.pending_cancellations(&agent, true).await?
            } else {
                Vec::new()
            };
            Self::mark_superseded(&mut cancellations, input_id);
            let mut events = self.cancellation_events(&agent, &cancellations)?;
            let mut tx = self.deps.resources.begin_resource_write().await?;
            let row = tx
                .stage_waiting_edit(
                    org_id,
                    project_id,
                    agent_id,
                    input_id,
                    cobordum_ports::storage::BacklogEdit::Promote,
                    cancellations.clone(),
                    &mut events,
                    self.deps.clock.now(),
                )
                .await?;
            let response = self.stage_canceled_continuation(&mut *tx, &events).await?;
            let input: AgentInputRecord = configuration::decode(&row)?;
            let updates = self.cancellation_updates(&agent, &cancellations)?;
            self.commit_tool_changes(tx, &events, &updates).await?;
            (agent, input, response)
        };
        if let Some(response) = response {
            self.dispatch_async(response).await;
        } else if agent.activity_state == AgentActivityState::Idle {
            self.dispatch_async(input.clone()).await;
        }
        Ok(input)
    }

    /// Enqueue a prompt with upstream taint on a pre-registered agent.
    pub async fn enqueue_and_run_agent_turn(
        &self,
        agent_id: PublicId,
        blocks: Vec<ContentBlock>,
        actor_id: Option<PublicId>,
        initial_taint: TaintLevel,
        execute_synchronously: bool,
    ) -> DomainResult<(AgentInputRecord, Option<TurnRunSummary>)> {
        if execute_synchronously {
            let (input, summary) = self
                .run_prompt_turn(agent_id, blocks, actor_id, initial_taint, None)
                .await?;
            return Ok((input, Some(summary)));
        }
        let input_lock = self.get_input_lock(agent_id).await;
        let input = {
            let _guard = input_lock.lock().await;
            let agent = self.get_agent_internal(agent_id).await?;
            self.enqueue_input_internal(
                &agent,
                blocks,
                AgentInputDeliveryMode::Queued,
                actor_id,
                None,
                None,
                initial_taint,
            )
            .await?
        };
        self.dispatch_async(input.clone()).await;
        Ok((input, None))
    }

    /// Execute a synchronous orchestrator prompt on an existing agent. Hold
    /// the admission lock through actor creation, ordering and the turn claim.
    /// A rejected prompt must never become background work.
    pub(crate) async fn run_prompt_turn(
        &self,
        agent_id: PublicId,
        blocks: Vec<ContentBlock>,
        actor_id: Option<PublicId>,
        initial_taint: TaintLevel,
        expected: Option<TurnExpectation<'_>>,
    ) -> DomainResult<(AgentInputRecord, TurnRunSummary)> {
        let admission = |lock_id| async move {
            let lock = self.get_input_lock(agent_id).await;
            let _guard = lock.lock().await;
            let (prior, mut agent) = self.agent_snapshot(agent_id).await?;
            if agent.id != agent_id
                || agent.state != AgentState::Active
                || agent.activity_state != AgentActivityState::Idle
                || expected.is_some_and(|e| {
                    agent.org_id != e.org_id
                        || agent.project_id != e.project_id
                        || agent.turn_counter != e.turn_counter
                        || agent.current_config_id != e.config_id
                        || agent.agent_profile_id != Some(e.profile_id)
                        || agent.factory_provider_target.as_deref() != Some(e.provider_target)
                })
            {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "the worker is busy or its conversation changed before dispatch",
                ));
            }
            let mut input = self.content_input(
                &agent,
                blocks,
                AgentInputDeliveryMode::Queued,
                actor_id,
                None,
                None,
                initial_taint,
            )?;
            let mut tx = self.lock_tree(&agent).await?;
            Self::stage_input_actor(&mut *tx, &mut input, None).await?;
            // A limit of one admits our content only if the queue was empty.
            // Both the temporary received row and the claim are private to tx.
            let row = Self::input_resource(&input, None, false)?;
            let queued = tx
                .stage_input(row, 1, Vec::new(), &mut [])
                .await
                .map_err(|err| {
                    if err.code == ErrorCode::AgentBacklogFull {
                        DomainError::new(
                            ErrorCode::StateTransitionConflict,
                            "another input is waiting for the worker",
                        )
                    } else {
                        err
                    }
                })?;
            input.backlog_order = queued.payload["backlog_order"]
                .as_i64()
                .ok_or_else(|| DomainError::internal("missing input order"))?;
            input.state = AgentInputState::Resolved;
            tx.replace(&queued, &Self::input_resource(&input, None, false)?)
                .await?;
            // A stricter resume can stop at another gate without a model
            // call. Apply its saved mode when reusing an existing worker,
            // including any later responses to that worker's tools.
            if let Some(expected) = expected {
                agent.sandbox_mode_override =
                    merge_sandbox_mode(agent.sandbox_mode_override, Some(expected.sandbox_mode));
            }
            self.begin_turn(&mut agent)?;
            let mut next = Self::agent_resource(&agent)?;
            next.created_at = prior.created_at;
            tx.replace(&prior, &next).await?;
            Self::require_active_lease(&mut *tx, agent.id, lock_id).await?;
            tx.commit().await?;
            Ok((agent, input))
        };
        self.run_owned_turn(agent_id, admission).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn content_input(
        &self,
        agent: &AgentRecord,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        actor_id: Option<PublicId>,
        idempotency_key: Option<String>,
        scheduled_for: Option<DateTime<Utc>>,
        initial_taint: TaintLevel,
    ) -> DomainResult<AgentInputRecord> {
        if agent.state == AgentState::Archived {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "cannot send input to an archived agent",
            ));
        }
        validate_input_content_blocks(&blocks)?;
        if blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::Media { .. }))
        {
            return Err(DomainError::new(
                ErrorCode::UnsupportedMediaType,
                "the configured model interface does not support inline media",
            ));
        }
        Ok(AgentInputRecord {
            id: PublicId::new(IdKind::AgentInput),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            input_kind: AgentInputKind::Content,
            delivery_mode,
            state: if scheduled_for.is_some() {
                AgentInputState::Scheduled
            } else {
                AgentInputState::Received
            },
            content_blocks: blocks,
            initial_taint,
            actor_id,
            idempotency_key,
            scheduled_for,
            backlog_order: 0, // allocated by the store under the agent queue lock
            created_at: self.deps.clock.now(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn enqueue_input_internal(
        &self,
        agent: &AgentRecord,
        blocks: Vec<ContentBlock>,
        delivery_mode: AgentInputDeliveryMode,
        actor_id: Option<PublicId>,
        idempotency_key: Option<String>,
        scheduled_for: Option<DateTime<Utc>>,
        initial_taint: TaintLevel,
    ) -> DomainResult<AgentInputRecord> {
        let input = self.content_input(
            agent,
            blocks,
            delivery_mode,
            actor_id,
            idempotency_key,
            scheduled_for,
            initial_taint,
        )?;
        Ok(self.insert_input(agent, input, false, None, None).await?.0)
    }

    pub(super) fn input_resource(
        input: &AgentInputRecord,
        name: Option<String>,
        cancel_open_interactions: bool,
    ) -> DomainResult<StoredResource> {
        let mut payload =
            serde_json::to_value(input).map_err(|e| DomainError::internal(e.to_string()))?;
        if cancel_open_interactions {
            payload["cancel_open_interactions"] = serde_json::Value::Bool(true);
        }
        Ok(StoredResource {
            id: input.id.encode(),
            org_id: Some(input.org_id.encode()),
            project_id: Some(input.project_id.encode()),
            parent_id: Some(input.agent_id.encode()),
            kind: KIND_AGENT_INPUT.to_owned(),
            name,
            state: payload["state"].as_str().map(str::to_owned),
            payload,
            created_at: input.created_at,
            updated_at: input.created_at,
            deleted_at: None,
        })
    }

    pub(super) async fn stage_input_actor(
        tx: &mut dyn ResourceWritePort,
        input: &mut AgentInputRecord,
        external: Option<ExternalActorParams>,
    ) -> DomainResult<()> {
        input.actor_id = Self::stage_attribution(
            tx,
            input.created_at,
            input.org_id,
            input.project_id,
            input.actor_id,
            external,
        )
        .await?;
        Ok(())
    }

    /// The caller holds the project lock. Resolving a form uses the same
    /// identity namespace and rollback boundary as a submitted input.
    pub(crate) async fn stage_attribution(
        tx: &mut dyn ResourceWritePort,
        now: DateTime<Utc>,
        org: PublicId,
        project: PublicId,
        principal: Option<PublicId>,
        external: Option<ExternalActorParams>,
    ) -> DomainResult<Option<PublicId>> {
        let (kind, tenant, id, display_name, metadata) = if let Some(actor) = external {
            (
                "external",
                actor.provider_tenant_id,
                actor.provider_user_id,
                actor.display_name,
                actor.metadata.map(|m| serde_json::json!(m)),
            )
        } else if let Some(principal) =
            principal.filter(|id| matches!(id.kind(), IdKind::User | IdKind::OrgApiKey))
        {
            ("cobordum", None, principal.encode(), None, None)
        } else {
            return Ok(principal);
        };
        let actor = stage_actor(
            tx,
            now,
            org,
            project,
            kind,
            tenant,
            Some(id),
            display_name,
            metadata,
        )
        .await?;
        Ok(Some(actor.id))
    }

    async fn insert_input(
        &self,
        agent: &AgentRecord,
        mut input: AgentInputRecord,
        cancel_open_interactions: bool,
        external: Option<ExternalActorParams>,
        trace_parent: Option<cobordum_domain::webhook::TraceParent>,
    ) -> DomainResult<(AgentInputRecord, bool)> {
        let name = input.idempotency_key.clone();
        let limit = if input.state == AgentInputState::Scheduled {
            MAX_SCHEDULED_AGENT_CONTENT_INPUTS
        } else {
            MAX_PENDING_AGENT_CONTENT_INPUTS
        };
        let mut cancellations = if cancel_open_interactions {
            self.pending_cancellations(agent, true).await?
        } else {
            Vec::new()
        };
        Self::mark_superseded(&mut cancellations, input.id);
        let mut events = self.cancellation_events(agent, &cancellations)?;
        // A scheduled retry can arrive after the due date. Use the same
        // locked lookup as any other enqueue so a concurrent cleanup cannot
        // make the key look unused. Never commit a new past-due input.
        let past_due = input
            .scheduled_for
            .is_some_and(|due| due <= input.created_at);
        let invalid_time = || DomainError::validation("scheduled_for must be in the future");
        if past_due && input.idempotency_key.is_none() {
            return Err(invalid_time());
        }

        // An attribution update is speculative until both admission and the
        // idempotency check succeed. A replay drops the entire transaction.
        let prior_actor_id = input.actor_id;
        let mut tx = if external.is_some()
            || input
                .actor_id
                .is_some_and(|id| matches!(id.kind(), IdKind::User | IdKind::OrgApiKey))
        {
            let mut tx = self.lock_tree(agent).await?;
            Self::stage_input_actor(&mut *tx, &mut input, external).await?;
            tx
        } else {
            self.deps.resources.begin_resource_write().await?
        };
        let mut record = Self::input_resource(&input, name, cancel_open_interactions)?;
        if let Some(parent) = trace_parent {
            record.payload["traceparent"] = parent.to_string().into();
        }
        let stored = if past_due {
            tx.lookup_input_replay(&record)
                .await?
                .ok_or_else(invalid_time)?
        } else {
            tx.stage_input(record, limit, cancellations.clone(), &mut events)
                .await?
        };
        let canceled = stored.payload["cancel_open_interactions"]
            .as_bool()
            .unwrap_or(false);
        let original_mode: Option<AgentInputDeliveryMode> = stored
            .payload
            .get("original_delivery_mode")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let saved: AgentInputRecord = serde_json::from_value(stored.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let inserted = saved.id == input.id;
        // Old rows may contain the authenticated user's ID directly.
        let legacy_user = prior_actor_id.is_some_and(|id| id.kind() == IdKind::User)
            && saved.actor_id == prior_actor_id;
        if !inserted
            && ((saved.actor_id != input.actor_id && !legacy_user)
                || saved.content_blocks != input.content_blocks
                || original_mode.unwrap_or(saved.delivery_mode) != input.delivery_mode
                || saved.input_kind != input.input_kind
                || saved.scheduled_for != input.scheduled_for
                || canceled != cancel_open_interactions)
        {
            return Err(DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "idempotency key already used with different input payload",
            ));
        }
        if !inserted {
            return Ok((saved, false));
        }
        let response = self.stage_canceled_continuation(&mut *tx, &events).await?;
        let updates = self.cancellation_updates(agent, &cancellations)?;
        self.commit_tool_changes(tx, &events, &updates).await?;
        if let Some(response) = response {
            self.dispatch_async(response).await;
        }
        Ok((saved, inserted))
    }

    pub(crate) async fn dispatch_async(&self, input: AgentInputRecord) {
        let runtime = self.clone();
        let agent_id = input.agent_id;
        if self.deps.config.queue_only_async {
            let _ = self
                .deps
                .event_bus
                .publish_control(WorkerControlSignal::WakeAgent { agent_id })
                .await;
        } else {
            tokio::spawn(async move {
                runtime.dispatch_queued_input_safely(agent_id, input).await;
            });
        }
    }
}

impl AgentRuntimeService {
    /// Returns `None` if a guardrail denied the input. It is consumed and
    /// audited, and the caller decides whether the turn can continue.
    pub(super) async fn admit_input(
        &self,
        agent: &mut AgentRecord,
        input: turn_lease::TurnInput,
        owner: turn_lease::TurnOwner,
        is_opening_event: bool,
        triggered_guardrails: &mut Vec<String>,
    ) -> DomainResult<Option<(AgentInputRecord, i64)>> {
        let turn_lease::TurnInput {
            record: opening_input,
            tx,
        } = input;
        let mut tx = match tx {
            Some(tx) => tx,
            None => self.deps.resources.begin_resource_write().await?,
        };
        let (prior, mut current) = Self::lock_running_turn(&mut *tx, agent).await?;

        let mut current_taint = current.taint_level.join(opening_input.initial_taint);
        let mut blocked = None;
        let mut metrics = Vec::new();
        let mut sanitized_blocks = Vec::new();
        for blk in &opening_input.content_blocks {
            match blk {
                ContentBlock::Text { text, metadata } => {
                    let gr = evaluate_text_guardrails(
                        &self.deps.config.default_guardrails,
                        text,
                        current_taint,
                    );
                    for v in &gr.violations {
                        triggered_guardrails.push(v.rule_id.clone());
                        let cat = serde_json::to_string(&v.category)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_owned();
                        let act = serde_json::to_string(&v.action)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_owned();
                        metrics.push((cat, act));
                    }
                    if !gr.allowed {
                        blocked = Some(gr.violations);
                        break;
                    }
                    current_taint = current_taint.join(gr.resulting_taint);
                    sanitized_blocks.push(ContentBlock::Text {
                        text: gr.sanitized_text.unwrap_or_else(|| text.clone()),
                        metadata: metadata.clone(),
                    });
                }
                other => sanitized_blocks.push(other.clone()),
            }
        }

        // Merge only the taint high-water mark. Never restore an old
        // Running state, turn counter or configuration from a stale worker.
        if current_taint > current.taint_level {
            current.taint_level = current_taint;
            current.updated_at = current.updated_at.max(self.deps.clock.now());
            let mut next = Self::agent_resource(&current)?;
            next.created_at = prior.created_at;
            tx.replace(&prior, &next).await?;
        }
        Self::require_active_lease(&mut *tx, current.id, owner.lock_id).await?;
        *agent = current;
        let observe = || {
            for (category, action) in metrics {
                self.deps
                    .metrics
                    .record_guardrail_trigger(&category, &action);
            }
        };
        if let Some(violations) = blocked {
            // A denied input is consumed but never enters model history.
            tx.commit().await?;
            observe();
            let _ = self
                .audit
                .record(
                    Some(agent.org_id),
                    Some(agent.project_id),
                    opening_input.actor_id,
                    AuditCategory::Agent,
                    "guardrail.input_blocked",
                    Some(agent.id.encode()),
                    AuditOutcome::Denied,
                    Some("contract_broker"),
                    serde_json::json!({"input_id": opening_input.id, "violations": violations}),
                )
                .await;
            return Ok(None);
        }
        let mut open_ev = AgentEvent {
            id: PublicId::new(IdKind::AgentEvent),
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            agent_profile_id: agent.agent_profile_id,
            parent_agent_id: agent.parent_agent_id,
            root_agent_id: agent.root_agent_id,
            turn_id: owner.turn_id,
            turn_sequence: agent.turn_counter,
            is_opening_event,
            sequence: 0,
            event_kind: AgentEventKind::AgentInput,
            created_at: self.deps.clock.now(),
            payload: AgentEventPayload::AgentInput {
                agent_input_id: opening_input.id,
                input_kind: opening_input.input_kind,
                actor_id: opening_input.actor_id,
                input_idempotency_key: opening_input.idempotency_key.clone(),
                control_type: None,
                interaction_id: None,
                agent_config_id: None,
                content_blocks: sanitized_blocks,
            },
        };
        Self::stage_turn_trace(&mut *tx, &open_ev).await?;
        tx.append_sequenced_event(&mut open_ev).await?;
        self.commit_events(tx, std::slice::from_ref(&open_ev))
            .await?;
        observe();
        Ok(Some((opening_input, open_ev.sequence)))
    }

    /// Steering joins the current turn at the next model boundary, only
    /// after every prior tool result is durable.
    pub(super) async fn admit_steering(
        &self,
        agent: &mut AgentRecord,
        owner: turn_lease::TurnOwner,
        triggered: &mut Vec<String>,
        cancel: &watch::Receiver<bool>,
    ) -> DomainResult<bool> {
        let mut inputs = self
            .deps
            .resources
            .pending_inputs(
                agent.org_id,
                agent.project_id,
                agent.id,
                PendingInputs::Received,
            )
            .await?;
        inputs.retain(|row| row.payload["delivery_mode"] == "steering");
        inputs.sort_by_key(|row| {
            (
                row.payload["backlog_order"].as_i64().unwrap_or_default(),
                row.created_at,
                row.id.clone(),
            )
        });
        let mut admitted = false;
        let turn = agent.turn_counter;
        for row in inputs {
            let input: AgentInputRecord = serde_json::from_value(row.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            match self
                .claim_turn_input(agent.id, &input, Some(turn), cancel)
                .await
            {
                Ok((_, snapshot)) => {
                    // A denied message must not end the turn it tried to
                    // join. The model never sees it.
                    admitted |= self
                        .admit_input(agent, snapshot, owner, false, triggered)
                        .await?
                        .is_some();
                }
                Err(error) if error.code == ErrorCode::StateTransitionConflict => {}
                Err(error) => return Err(error),
            }
        }
        Ok(admitted)
    }
}
