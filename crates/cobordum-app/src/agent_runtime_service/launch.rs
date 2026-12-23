//! A launch commits its agent, config, initial input, actor, optional
//! attachments and replay key together. No provider work runs in that commit.
use super::configuration::{Replay, decode, in_project};
use super::*;
use crate::auth_org_service::{KIND_PROJECT, current_project_grant};
use crate::platform_service::{
    BudgetAttachment, ConfiguredModel, KIND_INTEGRATION, SubscriptionAttachment, stage_budgets,
    stage_subscriptions,
};
use cobordum_domain::agent_config::ToolConfigEntry;
use cobordum_domain::identity::{ExternalActorParams, agent_name};
use cobordum_domain::integration::builtin_integration_definitions;
use cobordum_domain::rbac::{OrgRole, PrincipalKind, project_role_grants};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};

pub const KIND_ASSISTANT: &str = "member_assistant";

#[derive(Debug, Default)]
pub struct LaunchSubmission {
    pub profile: Option<PublicId>,
    pub config: Option<PublicId>,
    pub config_source: Option<ConfigSource>,
    pub name: Option<String>,
    pub sandbox_mode: Option<SandboxIsolationMode>,
    pub initial_input: Option<Vec<ContentBlock>>,
    pub actor: Option<ExternalActorParams>,
    pub trace_parent: Option<cobordum_domain::webhook::TraceParent>,
    pub tools: BTreeMap<String, ToolConfigEntry>,
    pub interaction_handlers: BTreeMap<String, serde_json::Value>,
    pub subscriptions: Vec<SubscriptionAttachment>,
    pub budgets: Vec<BudgetAttachment>,
    pub sync: bool,
}

#[derive(Debug)]
pub struct LaunchResult {
    pub agent: AgentRecord,
    pub config: Option<AgentConfigRecord>,
    pub input: Option<AgentInputRecord>,
    pub summary: Option<TurnRunSummary>,
}

struct PreparedLaunch {
    request: LaunchSubmission,
    replay: Replay,
    profile: Option<AgentProfile>,
    config: AgentConfigRecord,
    save_config: bool,
    permission: Action,
}

enum LaunchOrigin<'a> {
    Agent(Option<SwarmAgentLimits>),
    Factory(&'a FactoryProviderTarget),
}

fn validate_extensions(request: &LaunchSubmission) -> DomainResult<()> {
    for (name, entry) in &request.tools {
        if entry.tool_type != ConfigToolType::BuiltIn
            || entry.description.is_some()
            || entry.input_schema.is_some()
            || entry.timeout_seconds.is_some()
            || !(matches!(
                name.as_str(),
                "list_interaction_handlers" | "set_interaction_handler"
            ) || name
                .strip_prefix("int__")
                .and_then(|s| s.split_once("__"))
                .is_some())
        {
            return Err(DomainError::validation(
                "launch tools must be integration or interaction-handler tools",
            ));
        }
    }
    if request
        .interaction_handlers
        .values()
        .any(|params| !params.as_object().is_some_and(|o| o.is_empty()))
    {
        return Err(DomainError::validation(
            "interaction handlers accept empty objects",
        ));
    }
    if request.subscriptions.len() > 16 {
        return Err(DomainError::validation(
            "at most 16 subscriptions can be attached",
        ));
    }
    Ok(())
}

async fn validate_integrations(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    request: &LaunchSubmission,
) -> DomainResult<()> {
    let mut required = BTreeMap::<&str, Vec<&str>>::new();
    for handler in request.interaction_handlers.keys() {
        required.entry(handler).or_default();
    }
    for name in request.tools.keys() {
        if let Some((integration, operation)) =
            name.strip_prefix("int__").and_then(|s| s.split_once("__"))
        {
            required.entry(integration).or_default().push(operation);
        }
    }
    for (name, operations) in required {
        let missing = || DomainError::not_found("integration unavailable in project");
        let matches = tx
            .list(
                KIND_INTEGRATION,
                ResourceFilter {
                    org_id: Some(&org.encode()),
                    project_id: Some(&project.encode()),
                    name: Some(name),
                    ..Default::default()
                },
            )
            .await?;
        let [row] = matches.as_slice() else {
            return Err(missing());
        };
        let row = tx
            .lock(KIND_INTEGRATION, &row.id)
            .await?
            .filter(|r| in_project(r, org, project) && r.name.as_deref() == Some(name))
            .ok_or_else(missing)?;
        let integration: Integration = decode(&row)?;
        if !integration.connected || !integration.enabled || integration.name != name {
            return Err(missing());
        }
        let info = builtin_integration_definitions()
            .into_iter()
            .find(|i| i.kind == integration.kind)
            .ok_or_else(missing)?;
        if (request.interaction_handlers.contains_key(name) && !info.supports_interaction_handler)
            || operations
                .iter()
                .any(|operation| !info.tools.contains(operation))
        {
            return Err(DomainError::validation(
                "integration does not support requested operation",
            ));
        }
    }
    Ok(())
}

impl AgentRuntimeService {
    #[allow(clippy::too_many_arguments)]
    pub async fn launch_agent_with_swarm_limits(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        config: PublicId,
        profile: Option<PublicId>,
        name: Option<String>,
        initial_message: Option<String>,
        sandbox_mode: Option<SandboxIsolationMode>,
        swarm_limits: Option<SwarmAgentLimits>,
        sync: bool,
    ) -> DomainResult<(AgentRecord, Option<TurnRunSummary>)> {
        let request = LaunchSubmission {
            profile,
            config: Some(config),
            name,
            initial_input: initial_message
                .filter(|m| !m.trim().is_empty())
                .map(|text| {
                    vec![ContentBlock::Text {
                        text,
                        metadata: None,
                    }]
                }),
            sandbox_mode,
            sync,
            ..Default::default()
        };
        let launched = self
            .launch(
                ctx,
                org,
                project,
                request,
                None,
                LaunchOrigin::Agent(swarm_limits),
            )
            .await?;
        Ok((launched.agent, launched.summary))
    }

    pub(crate) async fn launch_factory_root(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        request: LaunchSubmission,
        provider_target: &FactoryProviderTarget,
    ) -> DomainResult<AgentRecord> {
        let launched = self
            .launch(
                ctx,
                org,
                project,
                request,
                None,
                LaunchOrigin::Factory(provider_target),
            )
            .await?;
        Ok(launched.agent)
    }

    pub async fn launch_with_input(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        request: LaunchSubmission,
        key: Option<&str>,
    ) -> DomainResult<LaunchResult> {
        ctx.require_project(org, project, Action::AgentOperate)?;
        let replay = Replay::new(ctx, org, project, "launch", key)?;
        if let Some(id) = replay.prior(self).await? {
            return self.replay_launch(ctx, org, project, id).await;
        }
        self.launch(ctx, org, project, request, key, LaunchOrigin::Agent(None))
            .await
    }

    async fn replay_launch(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<LaunchResult> {
        Ok(LaunchResult {
            agent: self.get_agent(ctx, org, project, id).await?,
            config: None,
            input: None,
            summary: None,
        })
    }

    fn new_root(
        &self,
        cfg: &AgentConfigRecord,
        profile: Option<PublicId>,
        name: Option<String>,
        sandbox_mode: Option<SandboxIsolationMode>,
        limits: Option<SwarmAgentLimits>,
    ) -> AgentRecord {
        let id = PublicId::new(IdKind::Agent);
        let now = self.deps.clock.now();
        AgentRecord {
            id,
            org_id: cfg.org_id,
            project_id: cfg.project_id,
            root_agent_id: id,
            parent_agent_id: None,
            subagent_key: None,
            agent_profile_id: profile,
            factory_provider_target: None,
            current_config_id: cfg.id,
            state: AgentState::Active,
            activity_state: AgentActivityState::Idle,
            name: name
                .unwrap_or_else(|| format!("agent-{}", &id.uuid().simple().to_string()[16..])),
            depth: 0,
            turn_counter: 0,
            sandbox_mode_override: merge_sandbox_mode(
                sandbox_mode,
                (self.deps.config.sandbox_mode == SandboxIsolationMode::DualSandbox)
                    .then_some(SandboxIsolationMode::DualSandbox),
            ),
            taint_level: TaintLevel::Trusted,
            swarm_run_id: limits.map(|l| l.swarm_run_id),
            swarm_max_total_agents: limits.map(|l| l.max_total_agents),
            swarm_max_messages_per_agent: limits.map(|l| l.max_messages_per_agent),
            last_turn_failure: None,
            created_at: now,
            updated_at: now,
            archived_at: None,
        }
    }

    async fn prepare_launch(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        mut request: LaunchSubmission,
        key: Option<&str>,
    ) -> DomainResult<PreparedLaunch> {
        ctx.require_project(org, project, Action::AgentOperate)?;
        request.name = request.name.as_deref().map(agent_name).transpose()?;
        let replay = Replay::new(ctx, org, project, "launch", key)?;
        let extend = !request.tools.is_empty() || !request.interaction_handlers.is_empty();
        let mut permission = Action::AgentOperate;
        if extend || !request.subscriptions.is_empty() || request.config_source.is_some() {
            permission = Action::ProjectManage;
            ctx.require_project(org, project, permission)?;
        }
        if !request.budgets.is_empty() {
            ctx.require_org(org, Action::OrgManage)?;
        }
        if request.config.is_some() && request.config_source.is_some() {
            return Err(DomainError::validation(
                "provide either config or config_source",
            ));
        }
        if let Some(actor) = &request.actor {
            if ctx.principal_kind != PrincipalKind::OrgApiKey || request.initial_input.is_none() {
                return Err(DomainError::validation(
                    "only an organization key may supply an external input actor",
                ));
            }
            actor.validate()?;
        }
        validate_extensions(&request)?;
        let profile = if let Some(id) = request.profile {
            Some(self.project_profile(ctx, org, project, id).await?)
        } else {
            None
        };
        let mut save_config = request.config_source.is_some();
        let mut config = if let Some(source) = &request.config_source {
            self.prepare_config(org, project, &source.source, source.source_format, None)
                .await?
        } else {
            let id = request
                .config
                .or_else(|| profile.as_ref().map(|p| p.current_config_id))
                .ok_or_else(|| {
                    DomainError::validation("profile, config or config_source is required")
                })?;
            let cfg = self.project_config(ctx, org, project, id).await?;
            self.select_for_agent(org, project, &cfg.compiled, cfg.configured_model_id)
                .await?;
            if profile.as_ref().is_some_and(|p| p.current_config_id != id) {
                permission = Action::ProjectManage;
                ctx.require_project(org, project, permission)?;
            }
            cfg
        };
        if extend {
            let mut def = config.compiled.definition.clone();
            for (name, tool) in &request.tools {
                def.tools
                    .get_or_insert_default()
                    .entry(name.clone())
                    .or_insert_with(|| tool.clone());
            }
            for (name, args) in &request.interaction_handlers {
                def.interaction_handlers
                    .get_or_insert_default()
                    .entry(name.clone())
                    .or_insert_with(|| args.clone());
            }
            if def != config.compiled.definition {
                let source = ConfigSource::from_definition(&def, config.source_format)?;
                config = self
                    .prepare_config(
                        org,
                        project,
                        &source.source,
                        source.source_format,
                        config.configured_model_id,
                    )
                    .await?;
                save_config = true;
            }
        }
        Ok(PreparedLaunch {
            request,
            replay,
            profile,
            config,
            save_config,
            permission,
        })
    }

    async fn launch(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        request: LaunchSubmission,
        key: Option<&str>,
        origin: LaunchOrigin<'_>,
    ) -> DomainResult<LaunchResult> {
        let mut plan = self.prepare_launch(ctx, org, project, request, key).await?;
        // Previously stored profiles may predate the display-name limits.
        let name = plan.request.name.take().or_else(|| {
            plan.profile
                .as_ref()
                .map(|p| cobordum_domain::identity::generated_resource_name(&p.name, p.id))
        });
        let (limits, target) = match origin {
            LaunchOrigin::Agent(limits) => (limits, None),
            LaunchOrigin::Factory(target) => (None, Some(Box::new(target.clone()))),
        };
        let mut agent = self.new_root(
            &plan.config,
            plan.request.profile,
            name,
            plan.request.sandbox_mode,
            limits,
        );
        agent.factory_provider_target = target;
        let agent_id = agent.id;
        let mut opening = if let Some(blocks) = plan.request.initial_input.take() {
            if blocks
                .iter()
                .any(|b| !matches!(b, ContentBlock::Text { .. }))
            {
                return Err(DomainError::validation(
                    "initial_input accepts only text blocks",
                ));
            }
            Some(
                self.content_input(
                    &agent,
                    blocks,
                    AgentInputDeliveryMode::Queued,
                    (plan.request.actor.is_none()
                        && matches!(
                            ctx.principal_kind,
                            PrincipalKind::User | PrincipalKind::OrgApiKey
                        ))
                    .then_some(ctx.principal_id),
                    None,
                    None,
                    if plan.request.actor.is_some() {
                        TaintLevel::Untrusted
                    } else {
                        TaintLevel::Trusted
                    },
                )?,
            )
        } else {
            None
        };

        // A racing retry can arrive after preflight. Only the transaction
        // which inserted the agent may execute or dispatch its opening turn.
        let result = if plan.request.sync && opening.is_some() {
            let plan = &mut plan;
            let admission = |lock_id| async move {
                self.begin_turn(&mut agent)?;
                let mut input = opening
                    .take()
                    .ok_or_else(|| DomainError::internal("missing opening input"))?;
                input.state = AgentInputState::Resolved;
                self.register_launch(ctx, plan, &mut agent, Some(&mut input), Some(lock_id))
                    .await?;
                Ok((agent, input))
            };
            self.run_owned_turn(agent_id, admission)
                .await
                .map(|(i, s)| (Some(i), Some(s)))
        } else {
            match self
                .register_launch(ctx, &mut plan, &mut agent, opening.as_mut(), None)
                .await
            {
                Ok(()) => {
                    if let Some(input) = &opening {
                        self.dispatch_async(input.clone()).await;
                    }
                    Ok((opening, None))
                }
                Err(error) => Err(error),
            }
        };
        let (input, summary) = match result {
            Err(e) if e.code == ErrorCode::IdempotencyKeyConflict => {
                let id = plan.replay.prior(self).await?.ok_or(e)?;
                return self.replay_launch(ctx, org, project, id).await;
            }
            result => result?,
        };
        let agent = self.get_agent_internal(agent_id).await?;
        Ok(LaunchResult {
            agent,
            config: Some(plan.config),
            input,
            summary,
        })
    }

    async fn register_launch(
        &self,
        ctx: &AuthContext,
        plan: &mut PreparedLaunch,
        agent: &mut AgentRecord,
        opening: Option<&mut AgentInputRecord>,
        lock_id: Option<Uuid>,
    ) -> DomainResult<()> {
        let (org, project) = (agent.org_id, agent.project_id);
        let mut tx = self
            .project_write(ctx, org, project, plan.permission)
            .await?;
        if plan.replay.locked::<PublicId>(&mut *tx).await?.is_some() {
            return Err(DomainError::new(
                ErrorCode::IdempotencyKeyConflict,
                "launch already committed",
            ));
        }
        if let Some(prior) = &plan.profile {
            let (_, current) = profiles::locked_profile(&mut *tx, org, project, prior.id).await?;
            if current.current_generation != prior.current_generation
                || current.current_config_id != prior.current_config_id
                || current.name != prior.name
            {
                return Err(DomainError::conflict("profile changed during launch"));
            }
        }
        validate_integrations(&mut *tx, org, project, &plan.request).await?;
        if plan.save_config {
            Self::stage_config(&mut *tx, &mut plan.config).await?;
            agent.current_config_id = plan.config.id;
        } else {
            Self::check_references(&mut *tx, &plan.config).await?;
        }
        Self::stage_agent(
            &mut *tx,
            agent,
            None,
            opening,
            plan.request.actor.take(),
            plan.request.trace_parent,
        )
        .await?;
        let now = agent.created_at;
        stage_budgets(
            &mut *tx,
            ctx,
            org,
            project,
            agent.id,
            &plan.request.budgets,
            now,
        )
        .await?;
        stage_subscriptions(
            &mut *tx,
            ctx,
            org,
            project,
            agent.id,
            &plan.request.subscriptions,
            now,
        )
        .await?;
        plan.replay.stage(&mut *tx, &agent.id, now).await?;
        if let Some(lock_id) = lock_id {
            Self::require_active_lease(&mut *tx, agent.id, lock_id).await?;
        }
        tx.commit().await?;
        self.audit_launch(ctx, agent).await;
        Box::pin(self.start_initial_machines(agent)).await;
        Ok(())
    }

    async fn audit_launch(&self, ctx: &AuthContext, agent: &AgentRecord) {
        let _ = self
            .audit
            .record(
                Some(agent.org_id),
                Some(agent.project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "agent.launched",
                Some(agent.id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"config_id": agent.current_config_id, "name": agent.name}),
            )
            .await;
    }

    /// Membership reads and assistant creation use the same binding order
    /// and visibility rule, under the parent organization's lock.
    pub(crate) async fn find_member_assistant(
        tx: &mut dyn ResourceWritePort,
        ctx: &AuthContext,
        org: PublicId,
    ) -> DomainResult<Option<AgentRecord>> {
        let owner = ctx.principal_id.encode();
        let existing = tx
            .list(
                KIND_ASSISTANT,
                ResourceFilter {
                    org_id: Some(&org.encode()),
                    parent_id: Some(&owner),
                    ..Default::default()
                },
            )
            .await?;
        for entry in existing {
            let Some(pid) = entry
                .project_id
                .as_deref()
                .and_then(|p| PublicId::parse(IdKind::Project, p).ok())
            else {
                continue;
            };
            if !ctx.can_project(org, pid, Action::AgentRead) {
                continue;
            }
            // A project grant can change between authentication and taking
            // the org lock, independently of the member's organization role.
            if ctx.effective_org_role(org) == Some(OrgRole::Member)
                && !current_project_grant(tx, org, pid, ctx.principal_id)
                    .await?
                    .is_some_and(|role| project_role_grants(role, Action::AgentRead))
            {
                continue;
            }
            if let Some(project) = tx.lock(KIND_PROJECT, &pid.encode()).await?
                && project.org_id.as_deref() == Some(&org.encode())
                && project.state.as_deref() == Some("active")
                && let Some(row) = tx.lock(KIND_AGENT, &entry.id).await?
                && in_project(&row, org, pid)
                && row.state.as_deref() == Some("active")
            {
                return decode(&row).map(Some);
            }
        }
        Ok(None)
    }

    /// The organization lock also serializes two launches of the same user's
    /// assistant from different projects. An unreadable prior agent is skipped.
    pub async fn member_assistant(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        model_id: PublicId,
    ) -> DomainResult<AgentRecord> {
        ctx.require_browser_session()?;
        let mut tx = self
            .project_write(ctx, org, project, Action::AgentOperate)
            .await?;
        if let Some(agent) = Self::find_member_assistant(&mut *tx, ctx, org).await? {
            return Ok(agent);
        }
        let missing = || DomainError::not_found("configured model not found");
        let row = tx
            .lock(KIND_CONFIGURED_MODEL, &model_id.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(missing)?;
        let model: ConfiguredModel = decode(&row)?;
        let provider = tx
            .lock(
                KIND_MODEL_PROVIDER,
                &model.model_provider_config_id.encode(),
            )
            .await?
            .filter(|r| r.org_id == row.org_id && row.parent_id.as_ref() == Some(&r.id))
            .ok_or_else(missing)?;
        let source = serde_json::json!({
            "version":"v1", "instruction":"You are a helpful Cobordum workspace assistant.",
            "model":{"provider_config":provider.name,"name":model.name},
            "tools":{"get_current_time":{}}
        })
        .to_string();
        let compiled = compile_agent_config(&source, ConfigSourceFormat::Json)?;
        let now = self.deps.clock.now();
        let mut cfg = AgentConfigRecord {
            id: PublicId::new(IdKind::AgentConfig),
            org_id: org,
            project_id: project,
            source,
            source_format: ConfigSourceFormat::Json,
            configured_model_id: Some(model_id),
            effective_definition_hash: compiled.effective_definition_hash.clone(),
            compiled,
            created_at: now,
        };
        Self::stage_config(&mut *tx, &mut cfg).await?;
        let mut agent = self.new_root(&cfg, None, Some("Assistant".to_owned()), None, None);
        Self::stage_agent(&mut *tx, &mut agent, None, None, None, None).await?;
        tx.insert(&StoredResource {
            id: agent.id.encode(),
            kind: KIND_ASSISTANT.to_owned(),
            org_id: Some(org.encode()),
            project_id: Some(project.encode()),
            parent_id: Some(ctx.principal_id.encode()),
            name: None,
            state: Some("active".to_owned()),
            payload: serde_json::json!({"project_id":project,"agent_id":agent.id}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        self.audit_launch(ctx, &agent).await;
        Ok(agent)
    }
}
