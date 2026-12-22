//! Summarize a page of agents or profiles without rereading the ledger for
//! each row. Ancestors are followed within their own project only.
use super::*;

impl PlatformService {
    pub async fn usage_totals_for_targets(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        targets: &[PublicId],
        since: Option<DateTime<Utc>>,
    ) -> DomainResult<BTreeMap<PublicId, Value>> {
        ctx.require_org(org, Action::OrgRead)?;
        validate_window(since, None)?;
        if targets.is_empty() {
            return Ok(BTreeMap::new());
        }
        let wanted: BTreeSet<_> = targets.iter().copied().collect();
        let mut totals: BTreeMap<_, _> = wanted.iter().map(|&id| (id, Totals::default())).collect();
        let mut owners = BTreeMap::new();
        let mut parents = BTreeMap::new();
        let mut projects = BTreeMap::new();
        for (kind, resource) in [
            (IdKind::Agent, KIND_AGENT),
            (IdKind::AgentProfile, KIND_AGENT_PROFILE),
        ] {
            if !wanted.iter().any(|id| id.kind() == kind) {
                continue;
            }
            for row in self
                .deps
                .resources
                .list(resource, Some(&org.encode()), None, None, true)
                .await?
            {
                let Some(pid) = row.project_id else { continue };
                let pid = PublicId::parse(IdKind::Project, &pid)?;
                if !ctx.can_project(org, pid, Action::ProjectRead) {
                    continue;
                }
                let id = PublicId::parse(kind, &row.id)?;
                if wanted.contains(&id) {
                    owners.insert(id, pid);
                    projects.insert(pid, String::new());
                }
                if kind == IdKind::Agent
                    && let Some(parent) = row.parent_id
                {
                    parents.insert((pid, id), PublicId::parse(IdKind::Agent, &parent)?);
                }
            }
        }
        if owners.len() != wanted.len() {
            return Err(DomainError::not_found("usage target not found"));
        }
        let ledger = Ledger::load(&self.deps, org, Some(&projects), since).await?;
        let now = self.deps.clock.now();
        // Many calls belong to the same worker. Resolve its requested
        // ancestors once. The visited set also bounds malformed legacy trees.
        let mut chains = BTreeMap::new();
        for call in &ledger.calls {
            if since.is_some_and(|s| call.started < s) || call.started > now {
                continue;
            }
            let project = call.project;
            if let Some(profile) = call.profile
                && owners.get(&profile) == Some(&project)
                && let Some(total) = totals.get_mut(&profile)
            {
                total.add(call);
            }
            let chain = chains.entry((project, call.agent)).or_insert_with(|| {
                let mut ancestors = Vec::new();
                let mut visited = BTreeSet::new();
                let mut id = call.agent;
                while visited.insert(id) {
                    if owners.get(&id) == Some(&project) {
                        ancestors.push(id);
                    }
                    let Some(&next) = parents.get(&(project, id)) else {
                        break;
                    };
                    id = next;
                }
                ancestors
            });
            for &id in chain.iter() {
                if let Some(total) = totals.get_mut(&id) {
                    total.add(call);
                }
            }
        }
        Ok(totals
            .into_iter()
            .map(|(id, value)| (id, json!(value)))
            .collect())
    }
}
