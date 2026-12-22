//! Profile names and generations are serialized under the project lock. Never
//! upsert an old snapshot over a concurrent promotion, rename or tombstone.
use super::configuration::{Replay, decode, encode, in_project};
use super::*;
use crate::platform_service::{BudgetAttachment, KIND_BUDGET, KIND_CRON_TRIGGER, stage_budgets};
use cobordum_domain::identity::resource_name;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};

const KIND_VERSION: &str = "agent_profile_version";

#[derive(Debug)]
pub struct ProfileDraft {
    pub name: String,
    pub description: String,
    pub config: PublicId,
    pub budgets: Vec<BudgetAttachment>,
}

#[derive(Debug, Default)]
pub struct ProfilePatch {
    pub name: Option<String>,
    pub description: Option<String>,
}

async fn checked_name(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    id: PublicId,
    name: &str,
) -> DomainResult<()> {
    let names = tx
        .list(
            KIND_AGENT_PROFILE,
            ResourceFilter {
                org_id: Some(&org.encode()),
                project_id: Some(&project.encode()),
                name: Some(name),
                ..Default::default()
            },
        )
        .await?;
    if names.iter().any(|r| r.id != id.encode()) {
        return Err(DomainError::conflict(
            "profile name already exists in project",
        ));
    }
    Ok(())
}

pub(super) async fn locked_profile(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    id: PublicId,
) -> DomainResult<(StoredResource, AgentProfile)> {
    let row = tx
        .lock(KIND_AGENT_PROFILE, &id.encode())
        .await?
        .filter(|r| in_project(r, org, project))
        .ok_or_else(|| DomainError::not_found("agent profile not found in project"))?;
    let profile = decode(&row)?;
    Ok((row, profile))
}

async fn check_config(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    id: PublicId,
) -> DomainResult<()> {
    tx.lock(KIND_AGENT_CONFIG, &id.encode())
        .await?
        .filter(|r| in_project(r, org, project))
        .ok_or_else(|| DomainError::not_found("agent config not found in project"))?;
    Ok(())
}

async fn save_version(tx: &mut dyn ResourceWritePort, profile: &AgentProfile) -> DomainResult<()> {
    tx.insert(&StoredResource {
        id: format!("{}:{}", profile.id, profile.current_generation),
        org_id: Some(profile.org_id.encode()),
        project_id: Some(profile.project_id.encode()),
        parent_id: Some(profile.id.encode()),
        kind: KIND_VERSION.to_owned(),
        name: None,
        state: None,
        payload: serde_json::json!({"config_id": profile.current_config_id, "generation": profile.current_generation}),
        created_at: profile.updated_at,
        updated_at: profile.updated_at,
        deleted_at: None,
    }).await
}

pub(super) async fn promote(
    tx: &mut dyn ResourceWritePort,
    row: &StoredResource,
    profile: &mut AgentProfile,
    current: PublicId,
    now: DateTime<Utc>,
) -> DomainResult<()> {
    if profile.current_config_id == current {
        return Ok(());
    }
    profile.current_config_id = current;
    profile.current_generation = profile
        .current_generation
        .checked_add(1)
        .ok_or_else(|| DomainError::conflict("profile generation limit reached"))?;
    profile.updated_at = now.max(profile.updated_at);
    let mut next = row.clone();
    next.updated_at = profile.updated_at;
    next.payload = encode(profile)?;
    tx.replace(row, &next).await?;
    save_version(tx, profile).await
}

impl AgentRuntimeService {
    pub async fn project_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<AgentProfile> {
        ctx.require_project(org, project, Action::ProjectRead)?;
        let row = self
            .deps
            .resources
            .get(KIND_AGENT_PROFILE, &id.encode())
            .await?
            .filter(|r| in_project(r, org, project))
            .ok_or_else(|| DomainError::not_found("agent profile not found in project"))?;
        decode(&row)
    }

    pub async fn create_agent_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        name: &str,
        description: &str,
        config: PublicId,
    ) -> DomainResult<AgentProfile> {
        self.save_profile(
            ctx,
            org,
            project,
            ProfileDraft {
                name: name.to_owned(),
                description: description.to_owned(),
                config,
                budgets: Vec::new(),
            },
            None,
        )
        .await
        .map(|p| p.0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_agent_profile_with_id(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        profile: PublicId,
        name: &str,
        description: &str,
        config: PublicId,
    ) -> DomainResult<AgentProfile> {
        // Factory and swarm profile names include a generated namespace.
        if profile.kind() != IdKind::AgentProfile || name.trim().is_empty() {
            return Err(DomainError::validation("invalid profile identity"));
        }
        // Keep generated factory and swarm names valid even for long
        // manifests, retaining a unique suffix after truncation.
        let name = if name.chars().count() > 64 {
            let prefix: String = name.chars().take(31).collect();
            format!("{}:{}", prefix.trim_end(), profile.uuid().simple())
        } else {
            name.to_owned()
        };
        let draft = ProfileDraft {
            name: cobordum_domain::identity::generated_resource_name(&name, profile),
            description: description.to_owned(),
            config,
            budgets: Vec::new(),
        };
        self.insert_profile(ctx, org, project, Some(profile), draft, None)
            .await
            .map(|p| p.0)
    }

    pub async fn save_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        draft: ProfileDraft,
        key: Option<&str>,
    ) -> DomainResult<(AgentProfile, bool)> {
        self.insert_profile(ctx, org, project, None, draft, key)
            .await
    }

    async fn insert_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        supplied_id: Option<PublicId>,
        draft: ProfileDraft,
        key: Option<&str>,
    ) -> DomainResult<(AgentProfile, bool)> {
        let replay = Replay::new(ctx, org, project, "profile", key)?;
        let mut tx = self
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        if let Some(id) = replay.locked(&mut *tx).await? {
            return Ok((locked_profile(&mut *tx, org, project, id).await?.1, false));
        }
        let name = resource_name(&draft.name)?;
        let id = supplied_id.unwrap_or_else(|| PublicId::new(IdKind::AgentProfile));
        checked_name(&mut *tx, org, project, id, &name).await?;
        check_config(&mut *tx, org, project, draft.config).await?;
        let now = self.deps.clock.now();
        let profile = AgentProfile {
            id,
            org_id: org,
            project_id: project,
            name,
            description: draft.description,
            current_config_id: draft.config,
            current_generation: 1,
            created_at: now,
            updated_at: now,
        };
        tx.insert(&StoredResource {
            id: id.encode(),
            org_id: Some(org.encode()),
            project_id: Some(project.encode()),
            parent_id: Some(project.encode()),
            kind: KIND_AGENT_PROFILE.to_owned(),
            name: Some(profile.name.clone()),
            state: Some("active".to_owned()),
            payload: encode(&profile)?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        save_version(&mut *tx, &profile).await?;
        stage_budgets(&mut *tx, ctx, org, project, id, &draft.budgets, now).await?;
        replay.stage(&mut *tx, &id, now).await?;
        tx.commit().await?;
        Ok((profile, true))
    }

    pub async fn patch_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        patch: ProfilePatch,
    ) -> DomainResult<AgentProfile> {
        let mut tx = self
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let (row, mut profile) = locked_profile(&mut *tx, org, project, id).await?;
        if patch.name.is_none() && patch.description.is_none() {
            return Err(DomainError::validation(
                "provide a profile name or description",
            ));
        }
        if let Some(name) = patch.name {
            profile.name = resource_name(&name)?;
            checked_name(&mut *tx, org, project, id, &profile.name).await?;
        }
        if let Some(description) = patch.description {
            profile.description = description;
        }
        profile.updated_at = profile.updated_at.max(self.deps.clock.now());
        let mut next = row.clone();
        next.name = Some(profile.name.clone());
        next.payload = encode(&profile)?;
        next.updated_at = profile.updated_at;
        tx.replace(&row, &next).await?;
        tx.commit().await?;
        Ok(profile)
    }

    pub async fn advance_profile_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        expected: PublicId,
        config: PublicId,
    ) -> DomainResult<AgentProfile> {
        self.change_profile_config(ctx, org, project, id, (Some(expected), config), None)
            .await
    }

    pub async fn change_profile_config(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        (expected, config): (Option<PublicId>, PublicId),
        key: Option<&str>,
    ) -> DomainResult<AgentProfile> {
        let replay = Replay::new(ctx, org, project, &format!("advance/{id}"), key)?;
        let mut tx = self
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let (row, mut profile) = locked_profile(&mut *tx, org, project, id).await?;
        if replay.locked::<PublicId>(&mut *tx).await?.is_some() {
            return Ok(profile);
        }
        if expected.is_some_and(|expected| expected != profile.current_config_id) {
            return Err(DomainError::conflict("expected_current_config_id mismatch"));
        }
        check_config(&mut *tx, org, project, config).await?;
        let now = self.deps.clock.now();
        promote(&mut *tx, &row, &mut profile, config, now).await?;
        replay.stage(&mut *tx, &id, now).await?;
        tx.commit().await?;
        Ok(profile)
    }

    pub async fn delete_profile(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let mut tx = self
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let (profile, _) = locked_profile(&mut *tx, org, project, id).await?;
        let filter = ResourceFilter {
            org_id: Some(&org.encode()),
            project_id: Some(&project.encode()),
            ..Default::default()
        };
        let now = self.deps.clock.now();
        for row in tx.list(KIND_BUDGET, filter).await? {
            if row.payload["agent_profile_id"] == id.encode() {
                if !ctx.can_org(org, Action::OrgManage) {
                    return Err(DomainError::conflict(
                        "only an organization manager can delete a budgeted profile",
                    ));
                }
                tx.remove(&row, now).await?;
            }
        }
        for row in tx
            .list(
                KIND_VERSION,
                ResourceFilter {
                    parent_id: Some(&id.encode()),
                    ..filter
                },
            )
            .await?
        {
            tx.remove(&row, now).await?;
        }
        for row in tx.list(KIND_CRON_TRIGGER, filter).await? {
            if row.payload["target"]["agent_profile_id"] == id.encode() {
                tx.remove(&row, now).await?;
            }
        }
        tx.remove(&profile, now).await?;
        tx.commit().await
    }
}
