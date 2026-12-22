//! Assemble overview activity before truncating projects or recents. Archived
//! launches count toward profile history but do not make a project active.
use super::*;
use chrono::{DateTime, Utc};
use cobordum_domain::execution::AgentState;
use std::cmp::Reverse;
use std::collections::BTreeSet;

const PROJECT_LIMIT: usize = 200;
const RECENT_LIMIT: usize = 20;

pub(in crate::routes) async fn get_org_overview(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let mut projects = app.auth_org.list_visible_projects(&ctx, org).await?;
    let visible: BTreeSet<_> = projects.iter().map(|(p, _)| p.id).collect();
    // Agent history can outlive a project. Scope both the counts and recent
    // records to projects that are still live and readable.
    let mut rows = agents(&app, &ctx, org, None).await?;
    rows.retain(|a| visible.contains(&a.project_id));
    let agents_count = rows.len();
    let index = activity_index(&app, &ctx, org, None, &rows).await?;
    let mut counts = BTreeMap::<_, usize>::new();
    let mut activity = BTreeMap::<PublicId, DateTime<Utc>>::new();
    for agent in &rows {
        if agent.parent_agent_id.is_none()
            && let Some(id) = agent.agent_profile_id
        {
            *counts.entry((agent.project_id, id)).or_default() += 1;
        }
    }
    rows.retain(|a| a.state == AgentState::Active && a.parent_agent_id.is_none());
    rows.sort_unstable_by_key(|a| Reverse((a.updated_at, a.id)));
    for agent in &rows {
        activity.entry(agent.project_id).or_insert(agent.updated_at);
    }
    let mut profiles = Vec::new();
    for row in visible_rows(&app, &ctx, org, None, KIND_AGENT_PROFILE).await? {
        let profile: AgentProfile = serde_json::from_value(row.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if visible.contains(&profile.project_id) {
            activity
                .entry(profile.project_id)
                .and_modify(|last| *last = (*last).max(profile.updated_at))
                .or_insert(profile.updated_at);
            profiles.push(profile);
        }
    }
    profiles.sort_unstable_by_key(|p| Reverse((p.updated_at, p.id)));
    projects.sort_unstable_by_key(|(p, _)| Reverse((activity.get(&p.id), p.created_at, p.id)));
    let project_activity: Vec<_> = projects
        .iter()
        .filter_map(|(p, _)| {
            let last = activity.get(&p.id)?;
            Some(json!({"project_id": p.id, "last_active_at": last}))
        })
        .collect();
    let displayed: Vec<_> = projects
        .iter()
        .take(PROJECT_LIMIT)
        .map(|(p, access)| visible_project(p, *access))
        .collect();

    let mut referenced = BTreeSet::new();
    let mut recent_agents = Vec::new();
    for agent in rows.iter().take(RECENT_LIMIT) {
        if let Some(id) = agent.agent_profile_id {
            referenced.insert((agent.project_id, id));
        }
        let cfg = app
            .agent_runtime
            .project_config(&ctx, org, agent.project_id, agent.current_config_id)
            .await?;
        let state = index
            .get(&agent.id)
            .ok_or_else(|| DomainError::internal("missing activity"))?;
        recent_agents.push(state.project(&app, agent, &cfg).await?);
    }
    let mut recent_profiles = Vec::new();
    for profile in profiles.iter().take(RECENT_LIMIT) {
        referenced.insert((profile.project_id, profile.id));
        recent_profiles.push(profile_value(&app, &ctx, profile, false).await?);
    }
    let references: Vec<_> = profiles
        .iter()
        .filter(|p| referenced.contains(&(p.project_id, p.id)))
        .map(|p| {
            let count = counts
                .get(&(p.project_id, p.id))
                .copied()
                .unwrap_or_default();
            json!({"id": p.id, "name": p.name, "agent_count": count})
        })
        .collect();
    Ok(Json(json!({
        "org_id": org, "projects_count": projects.len(), "agents_count": agents_count,
        "projects": displayed, "project_activity": project_activity,
        "recent_agents": recent_agents, "recent_agent_profiles": recent_profiles,
        "referenced_agent_profiles": references,
    })))
}
