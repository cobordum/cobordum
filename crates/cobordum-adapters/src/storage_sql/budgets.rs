//! Older profile and agent budgets were permitted to omit the target project.
//! Repair the missing index and JSON field together under the migration lock.
//! A mismatched or unresolvable legacy row must never move to another tenant.
use super::transactions::{WriteTx, db_error, on_connection};
use cobordum_domain::budget::{Budget, BudgetScope};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::public_id::{IdKind, PublicId};

impl WriteTx {
    pub(super) async fn backfill_budget_projects(&mut self) -> DomainResult<()> {
        let missing: Vec<(String, String, String)> = on_connection!(self, |conn| {
            sqlx::query_as(
                "SELECT id, org_id, payload FROM resources
                 WHERE kind = 'budget' AND org_id IS NOT NULL AND project_id IS NULL
                   AND deleted_at IS NULL AND (payload LIKE '%agent_id%' OR payload LIKE '%agent_profile_id%')
                 ORDER BY id",
            )
            .fetch_all(conn)
            .await
            .map_err(db_error)?
        });
        for (id, org, payload) in missing {
            let Ok(mut budget) = serde_json::from_str::<Budget>(&payload) else {
                continue;
            };
            if budget.id.kind() != IdKind::Budget
                || budget.id.encode() != id
                || budget.org_id.kind() != IdKind::Organization
                || budget.org_id.encode() != org
                || budget.project_id.is_some()
            {
                continue;
            }
            let (kind, target) = match (budget.scope, budget.agent_id, budget.agent_profile_id) {
                (BudgetScope::Profile, None, Some(profile)) => ("agent_profile", profile),
                (BudgetScope::Agent, Some(agent), None) => ("agent", agent),
                _ => continue,
            };
            let project: Option<String> = on_connection!(self, |conn| {
                sqlx::query_scalar(
                    "SELECT project_id FROM resources
                     WHERE kind = $1 AND id = $2 AND org_id = $3 AND project_id IS NOT NULL",
                )
                .bind(kind)
                .bind(target.encode())
                .bind(&org)
                .fetch_optional(conn)
                .await
                .map_err(db_error)?
            });
            let Some(project) = project else { continue };
            let Ok(pid) = PublicId::parse(IdKind::Project, &project) else {
                continue;
            };
            budget.project_id = Some(pid);
            if budget.validate_scope().is_err() {
                continue;
            }
            // Preserve the original precision, timestamps and any extensions.
            let mut value: serde_json::Value =
                serde_json::from_str(&payload).map_err(|e| DomainError::internal(e.to_string()))?;
            value["project_id"] = serde_json::Value::String(project.clone());
            on_connection!(self, |conn| {
                sqlx::query(
                    "UPDATE resources SET project_id = $1, payload = $2
                     WHERE kind = 'budget' AND id = $3 AND org_id = $4
                       AND payload = $5 AND project_id IS NULL AND deleted_at IS NULL",
                )
                .bind(project)
                .bind(value.to_string())
                .bind(&id)
                .bind(&org)
                .bind(payload)
                .execute(conn)
                .await
                .map_err(db_error)?;
            });
        }
        Ok(())
    }
}
