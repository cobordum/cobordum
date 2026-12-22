//! Serialize membership changes across runtime instances. A process-local
//! project mutex cannot protect a count or a descendant scan on another pod.
use super::*;

use crate::auth_org_service::KIND_PROJECT;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};

impl AgentRuntimeService {
    /// Structural writes share the project row as their serialization point,
    /// including the absence check implicit in counting a set of siblings.
    pub(super) async fn lock_tree(
        &self,
        agent: &AgentRecord,
    ) -> DomainResult<Box<dyn ResourceWritePort>> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        tx.lock(KIND_PROJECT, &agent.project_id.encode())
            .await?
            .filter(|row| row.org_id.as_deref() == Some(&agent.org_id.encode()))
            .ok_or_else(|| DomainError::not_found("agent project not found"))?;
        Ok(tx)
    }

    async fn project_members(
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
    ) -> DomainResult<Vec<AgentRecord>> {
        tx.list(
            KIND_AGENT,
            ResourceFilter {
                org_id: Some(&agent.org_id.encode()),
                project_id: Some(&agent.project_id.encode()),
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        .map(|row| {
            serde_json::from_value(row.payload).map_err(|e| DomainError::internal(e.to_string()))
        })
        .collect()
    }

    fn check_tree_capacity(
        project: &[AgentRecord],
        agent: &AgentRecord,
        spawn: Option<(&AgentRecord, &CompiledAgentConfig)>,
    ) -> DomainResult<()> {
        let active = project
            .iter()
            .filter(|other| other.state == AgentState::Active);
        let swarm_total_agents = active
            .clone()
            .filter(|other| match agent.swarm_run_id {
                Some(run) => other.swarm_run_id == Some(run),
                None => other.root_agent_id == agent.root_agent_id,
            })
            .count() as u32;
        let max_swarm_agents = agent
            .swarm_max_total_agents
            .unwrap_or(MAX_SWARM_AGENTS)
            .min(MAX_SWARM_AGENTS);
        let Some((parent, compiled)) = spawn else {
            // Explicit factory stages are not model-initiated spawn_agent
            // calls. A supplied swarm-wide budget still binds every stage.
            if swarm_total_agents >= max_swarm_agents {
                return Err(DomainError::forbidden("swarm agent limit reached"));
            }
            return Ok(());
        };
        let key = agent
            .subagent_key
            .as_ref()
            .ok_or_else(|| DomainError::internal("missing subagent key"))?;
        let sub_def = compiled
            .definition
            .subagents
            .as_ref()
            .and_then(|map| map.get(key))
            .ok_or_else(|| DomainError::not_found("missing subagent definition"))?;
        let siblings = active.filter(|other| other.parent_agent_id == Some(parent.id));
        check_spawn_quota(&SpawnQuotaInput {
            caller_depth: parent.depth,
            effective_max_depth: compiled
                .definition
                .max_depth
                .unwrap_or(DEFAULT_SUBAGENT_DEPTH),
            active_children_total: siblings.clone().count() as u32,
            max_subagents: compiled.definition.max_subagents,
            active_children_for_key: siblings
                .filter(|a| a.subagent_key == agent.subagent_key)
                .count() as u32,
            max_instances_for_key: sub_def.max_instances,
            swarm_total_agents,
            max_swarm_agents,
        })
    }

    /// Register the agent and its optional opening message together. The
    /// first queued row can use order 1 because the agent itself is new.
    pub(super) async fn register_agent(
        &self,
        agent: &mut AgentRecord,
        spawn: Option<(&AgentRecord, &CompiledAgentConfig)>,
        opening: Option<&mut AgentInputRecord>,
    ) -> DomainResult<()> {
        let mut tx = self.lock_tree(agent).await?;
        Self::stage_agent(&mut *tx, agent, spawn, opening, None, None).await?;
        tx.commit().await?;
        Box::pin(self.start_initial_machines(agent)).await;
        Ok(())
    }

    pub(super) async fn stage_agent(
        tx: &mut dyn ResourceWritePort,
        agent: &mut AgentRecord,
        spawn: Option<(&AgentRecord, &CompiledAgentConfig)>,
        opening: Option<&mut AgentInputRecord>,
        actor: Option<cobordum_domain::identity::ExternalActorParams>,
        trace_parent: Option<cobordum_domain::webhook::TraceParent>,
    ) -> DomainResult<()> {
        if let Some(parent_id) = agent.parent_agent_id {
            let row = tx
                .lock(KIND_AGENT, &parent_id.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("parent agent not found"))?;
            let parent: AgentRecord = serde_json::from_value(row.payload)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if parent.state != AgentState::Active
                || parent.org_id != agent.org_id
                || parent.project_id != agent.project_id
                || parent.root_agent_id != agent.root_agent_id
                || parent.swarm_run_id != agent.swarm_run_id
            {
                return Err(DomainError::conflict(
                    "parent agent is no longer active in this tree",
                ));
            }
            if let Some((expected, _)) = spawn
                && (expected.id != parent.id
                    || expected.current_config_id != parent.current_config_id)
            {
                return Err(DomainError::conflict(
                    "parent configuration changed during spawn",
                ));
            }
            agent.taint_level = agent.taint_level.join(parent.taint_level);
            agent.sandbox_mode_override =
                merge_sandbox_mode(parent.sandbox_mode_override, agent.sandbox_mode_override);
        }
        if spawn.is_some() || agent.swarm_run_id.is_some() {
            let members = Self::project_members(tx, agent).await?;
            Self::check_tree_capacity(&members, agent, spawn)?;
        }
        tx.insert(&Self::agent_resource(agent)?).await?;
        Box::pin(Self::stage_initial_machines(tx, agent)).await?;
        if let Some(input) = opening {
            Self::stage_input_actor(tx, input, actor).await?;
            input.initial_taint = input.initial_taint.join(agent.taint_level);
            input.backlog_order = 1;
            let mut row = Self::input_resource(input, None, false)?;
            if let Some(parent) = trace_parent {
                row.payload["traceparent"] = parent.to_string().into();
            }
            tx.insert(&row).await?;
        }
        Ok(())
    }

    /// A maintenance scan only proposes an archive. Input admission, live
    /// configuration edits and new descendants may have won since that scan.
    pub(crate) async fn archive_idle_subagent(
        &self,
        target: AgentRecord,
        parent_config: PublicId,
        cutoff: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        let spawn_lock = self.get_spawn_lock(target.project_id).await;
        let _guard = spawn_lock.lock().await;
        let tx = self.lock_tree(&target).await?;
        Ok(self
            .archive_in_transaction(tx, target, now, Some((parent_config, cutoff)))
            .await?
            .is_some())
    }

    /// Archive all descendants in one commit, then notify active owners.
    /// A concurrent attachment either commits before this scan or observes
    /// the archived parent. Take agent locks in encoded ID order to agree
    /// with the other multi-resource transactions.
    pub(super) async fn archive_subtree_locked(
        &self,
        target: AgentRecord,
        now: DateTime<Utc>,
        ctx: Option<&AuthContext>,
    ) -> DomainResult<(AgentRecord, Vec<PublicId>)> {
        let tx = if let Some(ctx) = ctx {
            self.project_write(ctx, target.org_id, target.project_id, Action::AgentOperate)
                .await?
        } else {
            self.lock_tree(&target).await?
        };
        self.archive_in_transaction(tx, target, now, None)
            .await?
            .ok_or_else(|| DomainError::internal("explicit archive skipped"))
    }

    async fn archive_in_transaction(
        &self,
        mut tx: Box<dyn ResourceWritePort>,
        target: AgentRecord,
        now: DateTime<Utc>,
        idle: Option<(PublicId, DateTime<Utc>)>,
    ) -> DomainResult<Option<(AgentRecord, Vec<PublicId>)>> {
        let members = Self::project_members(tx.as_mut(), &target).await?;
        // A live config edit locks the same project before replacing the
        // parent pointer to its immutable configuration.
        if let Some((parent_config, _)) = idle
            && !members.iter().any(|parent| {
                Some(parent.id) == target.parent_agent_id
                    && parent.current_config_id == parent_config
                    && parent.state == AgentState::Active
            })
        {
            return Ok(None);
        }
        let lineage: Vec<_> = members.iter().map(|a| (a.id, a.parent_agent_id)).collect();
        let descendants = collect_descendant_ids(target.id, &lineage);
        let mut ids = descendants.clone();
        ids.push(target.id);
        ids.sort_by_key(|id| id.encode());
        let mut archived = BTreeMap::new();
        let mut paused = BTreeSet::new();
        for id in ids {
            let prior = tx
                .lock(KIND_AGENT, &id.encode())
                .await?
                .ok_or_else(|| DomainError::not_found("agent missing from archive tree"))?;
            let mut record: AgentRecord = serde_json::from_value(prior.payload.clone())
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if record.org_id != target.org_id
                || record.project_id != target.project_id
                || record.root_agent_id != target.root_agent_id
            {
                return Err(DomainError::conflict("invalid agent lineage"));
            }
            // The same row lock serializes input admission. A rejection
            // also rolls back updates already staged for other descendants.
            if let Some((_, cutoff)) = idle {
                if id == target.id
                    && (record.state != AgentState::Active
                        || record.parent_agent_id != target.parent_agent_id
                        || record.subagent_key != target.subagent_key)
                {
                    return Ok(None);
                }
                if record.state == AgentState::Active
                    && (record.activity_state != AgentActivityState::Idle
                        || record.updated_at > cutoff
                        || tx.has_pending_agent_work(id, now).await?)
                {
                    return Ok(None);
                }
            }
            if record.state != AgentState::Archived {
                if record.activity_state == AgentActivityState::WaitingOnInteraction {
                    paused.insert(id);
                }
                record.state = AgentState::Archived;
                record.activity_state = AgentActivityState::Archived;
                record.archived_at = Some(now);
                record.updated_at = record.updated_at.max(now);
                let mut next = Self::agent_resource(&record)?;
                next.created_at = prior.created_at;
                tx.replace(&prior, &next).await?;
            }
            archived.insert(record.id, record);
        }
        // Acquire every agent lock before inspecting gates. Both pause and
        // claim take those same locks first, so a gate cannot appear between
        // this scan and the archive commit.
        let mut stops = Vec::new();
        for agent in archived.values() {
            stops.extend(lifecycle::terminations(&mut *tx, agent, |_| true).await?);
            crate::platform_service::retire_agent_machines(&mut *tx, agent, None, now).await?;
            let gates = tx
                .list(
                    KIND_INTERACTION,
                    ResourceFilter {
                        org_id: Some(&agent.org_id.encode()),
                        project_id: Some(&agent.project_id.encode()),
                        parent_id: Some(&agent.id.encode()),
                        state: Some("open"),
                        ..Default::default()
                    },
                )
                .await?;
            for gate in gates.iter().filter(|row| interactions::factory_gate(row)) {
                tx.cancel_archived_factory_gate(gate, now).await?;
            }
        }
        for cron in tx
            .list(
                crate::platform_service::KIND_CRON_TRIGGER,
                ResourceFilter {
                    org_id: Some(&target.org_id.encode()),
                    project_id: Some(&target.project_id.encode()),
                    ..Default::default()
                },
            )
            .await?
        {
            if cron.payload["target"]["agent_id"]
                .as_str()
                .and_then(|id| PublicId::parse(IdKind::Agent, id).ok())
                .is_some_and(|id| archived.contains_key(&id))
            {
                if idle.is_some() && cron.state.as_deref() == Some("enabled") {
                    return Ok(None);
                }
                tx.remove(&cron, now).await?;
            }
        }
        crate::open_factory_service::cancel_worker_pauses(&mut *tx, &target, &archived, now)
            .await?;
        tx.commit().await?;
        self.stop_processes(stops).await;
        let mut root = archived
            .remove(&target.id)
            .ok_or_else(|| DomainError::internal("missing archived root"))?;
        self.stop_archived_turn(&mut root, paused.contains(&target.id))
            .await?;
        for (id, agent) in &mut archived {
            self.stop_archived_turn(agent, paused.contains(id)).await?;
        }
        Ok(Some((root, descendants)))
    }
}
