//! Batch edits are independent compare-and-swap transactions. Expansion and
//! request validation finish before the first target can be changed.
mod source;

use super::configuration::{Replay, decode, in_project};
use super::*;
use serde_json::{Value, json};
use source::{Edit, Operation, ResultKind};

const MAX_TARGETS: usize = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditBatch {
    targets: Vec<Target>,
    edits: Vec<Edit>,
    #[serde(default)]
    on_failed_edit: FailureMode,
}

#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum FailureMode {
    #[default]
    Continue,
    Ignore,
    Stop,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Target {
    Profile {
        agent_profile_id: PublicId,
        #[serde(default = "yes")]
        apply_to_profile: bool,
        #[serde(default)]
        apply_to_instances: bool,
    },
    Agent {
        agent_id: PublicId,
    },
}

fn wire_target(id: PublicId) -> Value {
    if id.kind() == IdKind::AgentProfile {
        json!({"type":"profile","agent_profile_id":id})
    } else {
        json!({"type":"agent","agent_id":id})
    }
}

struct Batch<'a> {
    runtime: &'a AgentRuntimeService,
    ctx: &'a AuthContext,
    org: PublicId,
    project: PublicId,
    key: Option<&'a str>,
    operations: Vec<Operation<'a>>,
    failure: FailureMode,
}

impl AgentRuntimeService {
    pub async fn edit_agent_configs(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        batch: EditBatch,
        key: Option<&str>,
    ) -> DomainResult<Vec<Value>> {
        ctx.require_project(org, project, Action::ProjectManage)?;
        if !(1..=100).contains(&batch.edits.len())
            || !(1..=MAX_TARGETS).contains(&batch.targets.len())
        {
            return Err(DomainError::validation(
                "provide 1–500 targets and 1–100 edits",
            ));
        }
        let operations = batch
            .edits
            .iter()
            .map(Edit::operation)
            .collect::<DomainResult<_>>()?;
        let batch_ctx = Batch {
            runtime: self,
            ctx,
            org,
            project,
            key,
            operations,
            failure: batch.on_failed_edit,
        };
        let targets = batch_ctx.expand(batch.targets).await?;
        let mut results = Vec::with_capacity(targets.len());
        let mut skip = false;
        for id in targets {
            let target = wire_target(id);
            if skip {
                results.push(json!({"target":target,"status":"skipped"}));
                continue;
            }
            let mut result = json!({"target":target});
            let mut edits = Vec::new();
            if let Err(error) = batch_ctx.apply(id, &mut result, &mut edits).await {
                skip = batch_ctx.failure == FailureMode::Stop;
                result["status"] = json!("failed");
                result["code"] = json!(error.code);
                if error.code.http_status() >= 500 {
                    edits.clear();
                    result["error"] = json!("target write could not be confirmed");
                } else {
                    result["error"] = json!(error.message);
                }
            }
            if !edits.is_empty() {
                if result["status"] != "updated" {
                    for kind in &mut edits {
                        if *kind == ResultKind::Applied {
                            *kind = ResultKind::NotApplied;
                        }
                    }
                }
                result["edits"] = json!(edits);
            }
            results.push(result);
        }
        Ok(results)
    }
}

impl Batch<'_> {
    async fn expand(&self, targets: Vec<Target>) -> DomainResult<Vec<PublicId>> {
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        let mut agents = Vec::new();
        let mut expand = Vec::new();
        for target in targets {
            let id = match target {
                Target::Profile {
                    agent_profile_id: id,
                    apply_to_profile,
                    apply_to_instances,
                } => {
                    if id.kind() != IdKind::AgentProfile
                        || !(apply_to_profile || apply_to_instances)
                    {
                        return Err(DomainError::validation("invalid profile target"));
                    }
                    if apply_to_profile {
                        ordered.push(id);
                    }
                    if apply_to_instances {
                        expand.push(id);
                    }
                    id
                }
                Target::Agent { agent_id: id } => {
                    if id.kind() != IdKind::Agent {
                        return Err(DomainError::validation("invalid agent target"));
                    }
                    agents.push(id);
                    id
                }
            };
            if !seen.insert(id) {
                return Err(DomainError::validation("duplicate edit target"));
            }
        }
        if !agents.is_empty() || !expand.is_empty() {
            self.ctx
                .require_project(self.org, self.project, Action::AgentOperate)?;
        }
        ordered.extend(agents);
        if expand.is_empty() {
            return Ok(ordered);
        }
        let mut instances: BTreeMap<_, Vec<_>> =
            expand.iter().map(|&id| (id, Vec::new())).collect();
        let rows = self
            .runtime
            .deps
            .resources
            .list(
                KIND_AGENT,
                Some(&self.org.encode()),
                Some(&self.project.encode()),
                None,
                false,
            )
            .await?;
        for row in rows {
            if !in_project(&row, self.org, self.project) || row.state.as_deref() != Some("active") {
                continue;
            }
            let agent: AgentRecord = decode(&row)?;
            if agent.parent_agent_id.is_none()
                && agent.state == AgentState::Active
                && let Some(entries) = agent.agent_profile_id.and_then(|id| instances.get_mut(&id))
            {
                entries.push((agent.created_at, agent.id.encode(), agent.id));
            }
        }
        for id in expand {
            // An inaccessible/deleted profile cannot authorize changes to
            // surviving agents that formerly referenced it.
            if let Err(err) = self
                .runtime
                .project_profile(self.ctx, self.org, self.project, id)
                .await
            {
                if err.code != ErrorCode::NotFound {
                    return Err(err);
                }
                if !ordered.contains(&id) {
                    ordered.push(id);
                }
                continue;
            }
            if let Some(mut rows) = instances.remove(&id) {
                rows.sort_unstable();
                for (_, _, id) in rows {
                    if seen.insert(id) {
                        ordered.push(id);
                    }
                }
            }
        }
        if ordered.len() > MAX_TARGETS {
            return Err(DomainError::validation(
                "batch exceeds 500 expanded targets",
            ));
        }
        Ok(ordered)
    }

    async fn apply(
        &self,
        id: PublicId,
        result: &mut Value,
        edits: &mut Vec<ResultKind>,
    ) -> DomainResult<()> {
        let runtime = self.runtime;
        let (ctx, org, project) = (self.ctx, self.org, self.project);
        let replay = Replay::new(ctx, org, project, &format!("batch/{id}"), self.key)?;
        if let Some(previous) = replay.prior(runtime).await? {
            *result = previous;
            return Ok(());
        }
        let is_profile = id.kind() == IdKind::AgentProfile;
        let previous = if is_profile {
            let profile = runtime.project_profile(ctx, org, project, id).await?;
            result["current_generation"] = json!(profile.current_generation);
            profile.current_config_id
        } else {
            let agent = runtime.get_agent(ctx, org, project, id).await?;
            if agent.state != AgentState::Active {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "cannot edit archived agents",
                ));
            }
            agent.current_config_id
        };
        result["previous_config_id"] = json!(previous);
        result["current_config_id"] = json!(previous);
        let old = runtime.project_config(ctx, org, project, previous).await?;
        let (source, applied) = source::apply(&old, &self.operations)?;
        *edits = applied;
        if self.failure != FailureMode::Ignore
            && edits
                .iter()
                .any(|e| matches!(e, ResultKind::TextNotFound | ResultKind::PathNotFound))
        {
            return Err(DomainError::new(
                ErrorCode::EditConflict,
                "one or more edits did not match the source",
            ));
        }
        let mut cfg = if let Some(source) = source {
            Some(runtime.prepare_revision(&old, &source).await?)
        } else {
            None
        };
        let mut tx = runtime
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        if let Some(previous) = replay.locked(&mut *tx).await? {
            edits.clear();
            *result = previous;
            return Ok(());
        }
        let stale = || DomainError::new(ErrorCode::EditConflict, "target changed during edit");
        let mut notification = None;
        let now = runtime.deps.clock.now();
        if is_profile {
            let (row, mut profile) = profiles::locked_profile(&mut *tx, org, project, id).await?;
            if profile.current_config_id != previous {
                return Err(stale());
            }
            if let Some(cfg) = &mut cfg {
                AgentRuntimeService::stage_config(&mut *tx, cfg).await?;
                profiles::promote(&mut *tx, &row, &mut profile, cfg.id, now).await?;
            }
            result["current_generation"] = json!(profile.current_generation);
        } else if let Some(cfg) = &mut cfg {
            notification = Some(
                runtime
                    .stage_live_config(&mut *tx, ctx, id, Some(previous), cfg)
                    .await?,
            );
        } else {
            tx.lock(KIND_AGENT, &id.encode())
                .await?
                .filter(|row| {
                    in_project(row, org, project)
                        && row.state.as_deref() == Some("active")
                        && row.payload["current_config_id"] == previous.encode()
                })
                .ok_or_else(stale)?;
        }
        let current = cfg.map_or(previous, |cfg| cfg.id);
        result["current_config_id"] = json!(current);
        result["status"] = json!(if current == previous {
            "unchanged"
        } else {
            "updated"
        });
        replay.stage(&mut *tx, result, now).await?;
        if let Some((change, stops)) = notification {
            runtime.commit_events(tx, &[change.event]).await?;
            runtime.stop_processes(stops).await;
        } else {
            tx.commit().await?;
        }
        Ok(())
    }
}
