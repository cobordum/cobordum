//! Scope and filter before keyset pagination. Project activity is computed
//! from all visible agents so filtering a child cannot change its parent's
//! work indicators.
use super::agent_configs::{model_value, profile_value, scope};
use super::*;
use chrono::{DateTime, Utc};
use cobordum_app::agent_runtime_service::AgentRecord;
use cobordum_domain::agent_config::AgentConfigRecord;
use cobordum_domain::execution::{AgentActivityState, AgentState};
use cobordum_domain::machine::ProcessState;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct AgentQuery {
    name: Option<String>,
    sort: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    agent_profile_id: Option<String>,
    parent_agent_id: Option<String>,
    #[serde(default)]
    include_subagents: bool,
    #[serde(default)]
    include_archived: bool,
    #[serde(default)]
    include_usage: bool,
    activity_state: Option<AgentActivityState>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProfileQuery {
    name: Option<String>,
    sort: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    #[serde(default)]
    include_stats: bool,
    stats_since: Option<DateTime<Utc>>,
}

fn pagination(
    name: Option<String>,
    sort: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
) -> DomainResult<Page> {
    if name
        .as_deref()
        .is_some_and(|s| !(1..=200).contains(&s.chars().count()))
    {
        return Err(DomainError::validation(
            "name filter must contain 1 to 200 characters",
        ));
    }
    if sort.as_deref().is_some_and(|s| {
        !matches!(
            s,
            "name" | "-name" | "created_at" | "-created_at" | "updated_at" | "-updated_at"
        )
    }) {
        return Err(DomainError::validation("invalid sort order"));
    }
    let mut page = Page::from_query(limit, cursor);
    page.name = name;
    page.sort = sort;
    Ok(page)
}

fn order(
    sort: &str,
    name: &str,
    created: DateTime<Utc>,
    updated: DateTime<Utc>,
    id: PublicId,
) -> (String, String) {
    let value = match sort.trim_start_matches('-') {
        "name" => name.to_lowercase(),
        "updated_at" => updated.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        _ => created.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
    };
    (value, id.encode())
}

pub(super) async fn visible_rows(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    kind: &str,
) -> DomainResult<Vec<StoredResource>> {
    let action = if kind == KIND_AGENT_PROFILE {
        Action::ProjectRead
    } else {
        Action::AgentRead
    };
    if let Some(pid) = project {
        ctx.require_project(org, pid, action)?;
    } else {
        ctx.require_org(org, Action::OrgRead)?;
    }
    let oid = org.encode();
    let pid = project.map(|id| id.encode());
    let mut rows = app
        .deps
        .resources
        .list(kind, Some(&oid), pid.as_deref(), None, false)
        .await?;
    rows.retain(|row| {
        row.org_id.as_ref() == Some(&oid)
            && row.payload["id"] == row.id
            && (kind == KIND_INTERACTION || row.payload["org_id"] == oid)
            && row.project_id.as_deref().is_some_and(|p| {
                row.payload["project_id"] == p
                    && PublicId::parse(IdKind::Project, p).is_ok_and(|id| {
                        project.is_none_or(|pid| pid == id) && ctx.can_project(org, id, action)
                    })
            })
    });
    Ok(rows)
}

pub(super) async fn agents(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
) -> DomainResult<Vec<AgentRecord>> {
    visible_rows(app, ctx, org, project, KIND_AGENT)
        .await?
        .into_iter()
        .map(|r| {
            serde_json::from_value(r.payload).map_err(|e| DomainError::internal(e.to_string()))
        })
        .collect()
}

#[derive(Default)]
pub(super) struct Activity {
    questions: usize,
    permissions: usize,
    processes: Vec<(DateTime<Utc>, String)>,
    children: Vec<(DateTime<Utc>, String)>,
}

impl Activity {
    fn state(&self, agent: &AgentRecord) -> AgentActivityState {
        if agent.state == AgentState::Archived {
            AgentActivityState::Archived
        } else if self.questions + self.permissions > 0 {
            AgentActivityState::WaitingOnInteraction
        } else if agent.activity_state == AgentActivityState::WaitingOnInteraction {
            // A custom callback can pause a worker without opening a human form.
            AgentActivityState::Running
        } else {
            agent.activity_state
        }
    }

    pub(super) async fn project(
        &self,
        app: &Application,
        agent: &AgentRecord,
        cfg: &AgentConfigRecord,
    ) -> DomainResult<Value> {
        let next = app.deps.events.next_sequence(agent.id).await?;
        let mut last = agent.created_at;
        if next > 1
            && let Some(event) = app
                .deps
                .events
                .list_events(agent.id, next.saturating_sub(2), 1)
                .await?
                .first()
            && event.org_id == agent.org_id
            && event.project_id == agent.project_id
            && event.agent_id == agent.id
        {
            last = event.created_at;
        }
        let mut value = json!(agent);
        value["model"] = model_value(app, cfg, false).await?;
        value["activity"] = json!({
            "state":self.state(agent),"last_activity_at":last,
            "open_interactions":{"question_count":self.questions,"permission_request_count":self.permissions},
            "running_processes":{"count":self.processes.len(),"process_ids":self.processes.iter().take(20).map(|(_,id)|id).collect::<Vec<_>>()},
            "working_subagents":{"count":self.children.len(),"agent_ids":self.children.iter().take(20).map(|(_,id)|id).collect::<Vec<_>>()}
        });
        Ok(value)
    }
}

pub(super) async fn activity_index(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    agents: &[AgentRecord],
) -> DomainResult<BTreeMap<PublicId, Activity>> {
    let by_id: BTreeMap<_, _> = agents.iter().map(|a| (a.id, a)).collect();
    let mut index: BTreeMap<_, _> = agents.iter().map(|a| (a.id, Activity::default())).collect();
    for kind in [KIND_INTERACTION, KIND_PROCESS] {
        for row in visible_rows(app, ctx, org, project, kind).await? {
            let Some(agent) = row
                .parent_id
                .as_deref()
                .and_then(|id| PublicId::parse(IdKind::Agent, id).ok())
                .and_then(|id| by_id.get(&id))
            else {
                continue;
            };
            if row.payload["agent_id"] != agent.id.encode()
                || row.project_id.as_ref() != Some(&agent.project_id.encode())
                || agent.state != AgentState::Active
            {
                continue;
            }
            let activity = index.entry(agent.id).or_default();
            if kind == KIND_INTERACTION && row.state.as_deref() == Some("open") {
                match row.payload["interaction_kind"].as_str() {
                    Some("question") => activity.questions += 1,
                    Some("permission") => activity.permissions += 1,
                    _ => {}
                }
            } else if kind == KIND_PROCESS
                && serde_json::from_value::<ProcessState>(row.payload["state"].clone())
                    .is_ok_and(|s| s.is_live())
            {
                activity.processes.push((row.created_at, row.id));
            }
        }
    }

    // Propagate working status one edge at a time. Visit every ID at most
    // once, including malformed legacy cycles and multiple working siblings.
    let mut queue: VecDeque<_> = agents
        .iter()
        .filter(|a| {
            a.state == AgentState::Active
                && index.get(&a.id).is_some_and(|activity| {
                    activity.state(a) != AgentActivityState::Idle || !activity.processes.is_empty()
                })
        })
        .collect();
    let mut visited = BTreeSet::new();
    while let Some(agent) = queue.pop_front() {
        if !visited.insert(agent.id) {
            continue;
        }
        if let Some(parent) = agent.parent_agent_id.and_then(|id| by_id.get(&id))
            && parent.project_id == agent.project_id
            && parent.root_agent_id == agent.root_agent_id
            && parent.state == AgentState::Active
            && parent.id != agent.id
        {
            index
                .entry(parent.id)
                .or_default()
                .children
                .push((agent.created_at, agent.id.encode()));
            queue.push_back(parent);
        }
    }
    for activity in index.values_mut() {
        activity.children.sort_unstable();
        activity.processes.sort_unstable();
    }
    Ok(index)
}

pub(super) async fn agent_value(
    app: &Application,
    ctx: &AuthContext,
    agent: &AgentRecord,
    cfg: &AgentConfigRecord,
) -> DomainResult<Value> {
    let all = agents(app, ctx, agent.org_id, Some(agent.project_id)).await?;
    let mut index = activity_index(app, ctx, agent.org_id, Some(agent.project_id), &all).await?;
    index
        .remove(&agent.id)
        .unwrap_or_default()
        .project(app, agent, cfg)
        .await
}

async fn list_agents(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    query: AgentQuery,
) -> DomainResult<Json<Value>> {
    let page = pagination(query.name, query.sort, query.limit, query.cursor)?;
    let sort = page.sort.as_deref().unwrap_or("-created_at");
    let profile = query
        .agent_profile_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::AgentProfile, s))
        .transpose()?;
    let parent = query
        .parent_agent_id
        .as_deref()
        .map(|s| PublicId::parse(IdKind::Agent, s))
        .transpose()?;
    let include_archived =
        query.include_archived || query.activity_state == Some(AgentActivityState::Archived);
    let include_subagents = query.include_subagents || parent.is_some();
    let mut rows = agents(app, ctx, org, project).await?;
    let index = activity_index(app, ctx, org, project, &rows).await?;
    rows.retain(|agent| {
        (include_archived || agent.state != AgentState::Archived)
            && (include_subagents || agent.parent_agent_id.is_none())
            && parent.is_none_or(|p| agent.parent_agent_id == Some(p))
            && profile.is_none_or(|p| agent.agent_profile_id == Some(p))
            && query.activity_state.is_none_or(|s| {
                index
                    .get(&agent.id)
                    .is_some_and(|activity| activity.state(agent) == s)
            })
            && page
                .name
                .as_deref()
                .is_none_or(|name| page::name_matches(name, &agent.name))
    });
    let scope = json!([
        "agents",
        org,
        project,
        profile,
        parent,
        include_subagents,
        include_archived,
        query.activity_state,
        query.include_usage
    ])
    .to_string();
    let (rows, next) = page.take(
        &scope,
        rows,
        |a| order(sort, &a.name, a.created_at, a.updated_at, a.id),
        sort.starts_with('-'),
    )?;
    let totals = if query.include_usage {
        let ids = rows.iter().map(|a| a.id).collect::<Vec<_>>();
        app.platform
            .usage_totals_for_targets(ctx, org, &ids, None)
            .await?
    } else {
        BTreeMap::new()
    };
    let mut data = Vec::with_capacity(rows.len());
    for agent in rows {
        let cfg = app
            .agent_runtime
            .project_config(ctx, org, agent.project_id, agent.current_config_id)
            .await?;
        let activity = index
            .get(&agent.id)
            .ok_or_else(|| DomainError::internal("missing activity"))?;
        let mut value = activity.project(app, &agent, &cfg).await?;
        if let Some(usage) = totals.get(&agent.id) {
            value["usage"] = usage.clone();
        }
        data.push(value);
    }
    Ok(Json(json!({"agents":data,"data":data,"next_cursor":next})))
}

pub(super) async fn list_project_agents(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Query(query): Query<AgentQuery>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&path)?;
    Ok(list_agents(&app, &ctx, org, Some(project), query).await?)
}

pub(super) async fn list_org_agents(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(query): Query<AgentQuery>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org)?;
    Ok(list_agents(&app, &ctx, org, None, query).await?)
}

async fn list_profiles(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    query: ProfileQuery,
) -> DomainResult<Json<Value>> {
    let page = pagination(query.name, query.sort, query.limit, query.cursor)?;
    let sort = page.sort.as_deref().unwrap_or("-created_at");
    if query.stats_since.is_some() && !query.include_stats {
        return Err(DomainError::validation(
            "stats_since requires include_stats",
        ));
    }
    let mut rows = Vec::new();
    for row in visible_rows(app, ctx, org, project, KIND_AGENT_PROFILE).await? {
        let profile: AgentProfile = serde_json::from_value(row.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if page
            .name
            .as_deref()
            .is_none_or(|name| page::name_matches(name, &profile.name))
        {
            rows.push(profile);
        }
    }
    let scope = json!([
        "profiles",
        org,
        project,
        query.include_stats,
        query.stats_since
    ])
    .to_string();
    let (rows, next) = page.take(
        &scope,
        rows,
        |p| order(sort, &p.name, p.created_at, p.updated_at, p.id),
        sort.starts_with('-'),
    )?;
    let mut counts = BTreeMap::<_, usize>::new();
    let totals = if query.include_stats {
        for agent in agents(app, ctx, org, project).await? {
            if agent.state == AgentState::Active
                && agent.parent_agent_id.is_none()
                && let Some(id) = agent.agent_profile_id
            {
                *counts.entry((agent.project_id, id)).or_default() += 1;
            }
        }
        let ids = rows.iter().map(|a| a.id).collect::<Vec<_>>();
        app.platform
            .usage_totals_for_targets(ctx, org, &ids, query.stats_since)
            .await?
    } else {
        BTreeMap::new()
    };
    let mut data = Vec::with_capacity(rows.len());
    for profile in &rows {
        let mut value = profile_value(app, ctx, profile, false).await?;
        if let Some(usage) = totals.get(&profile.id) {
            value["stats"] = json!({"agent_count":counts.get(&(profile.project_id,profile.id)).copied().unwrap_or_default(),"usage":usage});
        }
        data.push(value);
    }
    Ok(Json(
        json!({"agent_profiles":rows,"data":data,"next_cursor":next}),
    ))
}

pub(super) async fn list_project_profiles(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Query(query): Query<ProfileQuery>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&path)?;
    Ok(list_profiles(&app, &ctx, org, Some(project), query).await?)
}

pub(super) async fn list_org_profiles(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(query): Query<ProfileQuery>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org)?;
    Ok(list_profiles(&app, &ctx, org, None, query).await?)
}
