//! Discover a checkpoint after losing the initial response. A cursor only
//! describes a position in one project and filter. It grants no access.
use super::*;
use crate::auth_org_service::KIND_PROJECT;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use cobordum_domain::factory_checkpoint::{FactoryRunPhase, FactoryRunSummary};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactoryRunQuery {
    pub status: Option<FactoryRunPhase>,
    pub limit: Option<u8>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactoryRunPage {
    pub data: Vec<FactoryRunSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    version: u8,
    org: PublicId,
    project: PublicId,
    status: Option<FactoryRunPhase>,
    created_at: DateTime<Utc>,
    run: PublicId,
}

impl OpenFactoryService {
    /// Ordered by immutable creation time and ID so that resuming a row
    /// cannot move it to the other side of a page boundary.
    pub async fn list_factory_runs(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        query: FactoryRunQuery,
    ) -> DomainResult<FactoryRunPage> {
        ctx.require_project(org, project, Action::AgentOperate)?;
        ctx.require_project(org, project, Action::ProjectManage)?;
        self.deps
            .resources
            .get(KIND_PROJECT, &project.encode())
            .await?
            .filter(|row| row.org_id.as_deref() == Some(&org.encode()))
            .ok_or_else(|| DomainError::not_found("project not found in org"))?;
        let limit = query.limit.unwrap_or(20);
        if !(1..=100).contains(&limit) {
            return Err(DomainError::validation("limit must be in 1..=100"));
        }
        let before = if let Some(raw) = query.cursor {
            let invalid = || DomainError::validation("invalid cursor for this factory run list");
            if raw.len() > 1024 {
                return Err(invalid());
            }
            let bytes = URL_SAFE_NO_PAD.decode(raw).map_err(|_| invalid())?;
            let cursor: Cursor = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if cursor.version != 1
                || cursor.org != org
                || cursor.project != project
                || cursor.status != query.status
                || cursor.run.kind() != IdKind::OpenFactoryRun
            {
                return Err(invalid());
            }
            Some((cursor.created_at, cursor.run))
        } else {
            None
        };
        let mut data = self
            .deps
            .resources
            .page_factory_runs(org, project, query.status, before, limit + 1)
            .await?;
        let next_cursor = if data.len() > usize::from(limit) {
            data.truncate(usize::from(limit));
            let last = &data[usize::from(limit) - 1];
            let encoded = serde_json::to_vec(&Cursor {
                version: 1,
                org,
                project,
                status: query.status,
                created_at: last.created_at,
                run: last.run_id,
            })
            .map_err(|e| DomainError::internal(e.to_string()))?;
            Some(URL_SAFE_NO_PAD.encode(encoded))
        } else {
            None
        };
        Ok(FactoryRunPage { data, next_cursor })
    }
}
