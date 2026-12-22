//! Reports have immutable IDs. Commit each evaluation with its audit entry,
//! then publish the learning cycle, verified lessons and promotion decisions
//! together. No model calls take place under a database lock.
use super::*;
use crate::secret_skill_memory_service::KIND_MEMORY_STORE;
use bytes::Bytes;
use cobordum_domain::audit::{AuditCategory, AuditOutcome, AuditRecordInput};
use cobordum_domain::memory::MemoryStore;
use cobordum_ports::storage::MemoryFileWrite;
use serde_json::json;

impl EvalLearningService {
    pub(super) async fn publish_eval(
        &self,
        ctx: &AuthContext,
        suite: &EvalSuite,
        run: &EvalRun,
    ) -> DomainResult<()> {
        let row = StoredResource {
            id: run.id.to_string(),
            org_id: Some(run.org_id.encode()),
            project_id: Some(run.project_id.encode()),
            parent_id: Some(run.suite_id.to_string()),
            kind: KIND_EVAL_RUN.to_owned(),
            name: Some(suite.name.clone()),
            state: Some(if run.passed { "passed" } else { "failed" }.to_owned()),
            payload: serde_json::to_value(run).map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: run.started_at,
            updated_at: run.completed_at,
            deleted_at: None,
        };
        let entry = AuditRecordInput {
            org_id: Some(run.org_id),
            project_id: Some(run.project_id),
            actor_id: Some(ctx.principal_id),
            category: AuditCategory::Agent,
            action: "eval.run_completed".to_owned(),
            resource_id: Some(row.id.clone()),
            outcome: if run.passed {
                AuditOutcome::Succeeded
            } else {
                AuditOutcome::Failed
            },
            trace_id: None,
            sandbox_zone: Some("eval_engine".to_owned()),
            details: json!({
                "suite_id": run.suite_id,
                "config_id": run.agent_config_id,
                "pass_rate_pct": run.pass_rate_pct,
                "mean_score_pct": run.mean_score_pct,
            }),
            occurred_at: run.completed_at,
        };
        let mut tx = self
            .runtime
            .project_write(ctx, run.org_id, run.project_id, Action::AgentOperate)
            .await?;
        tx.insert(&row).await?;
        self.audit.commit_with_audit(tx, vec![entry]).await
    }

    pub(super) async fn publish_cycle(
        &self,
        ctx: &AuthContext,
        suite: &EvalSuite,
        cycle: &RecursiveLearningCycle,
        lesson_store: Option<&MemoryStore>,
    ) -> DomainResult<()> {
        let row = StoredResource {
            id: cycle.id.to_string(),
            org_id: Some(cycle.org_id.encode()),
            project_id: Some(cycle.project_id.encode()),
            parent_id: Some(cycle.eval_suite_id.to_string()),
            kind: KIND_LEARNING_CYCLE.to_owned(),
            name: Some(suite.name.clone()),
            state: Some(
                if cycle.converged {
                    "converged"
                } else {
                    "completed"
                }
                .to_owned(),
            ),
            payload: serde_json::to_value(cycle)
                .map_err(|e| DomainError::internal(e.to_string()))?,
            created_at: cycle.started_at,
            updated_at: cycle.completed_at,
            deleted_at: None,
        };
        let entries = cycle
            .generations
            .iter()
            .map(|generation| AuditRecordInput {
                org_id: Some(cycle.org_id),
                project_id: Some(cycle.project_id),
                actor_id: Some(ctx.principal_id),
                category: AuditCategory::Agent,
                action: "learning.generation_completed".to_owned(),
                resource_id: Some(generation.candidate_config_id.encode()),
                outcome: if generation.outcome.is_promoted() {
                    AuditOutcome::Succeeded
                } else {
                    AuditOutcome::Denied
                },
                trace_id: None,
                sandbox_zone: Some("recursive_learning".to_owned()),
                details: json!({
                    "cycle_id": cycle.id,
                    "generation": generation.generation,
                    "outcome": generation.outcome,
                    "delta_pct": generation.delta_pct,
                    "untrusted_lessons": generation.untrusted_lessons,
                    "candidate_score_pct": generation.candidate_score_pct,
                    "base_eval_run_id": generation.base_eval_run_id,
                    "candidate_eval_run_id": generation.candidate_eval_run_id,
                }),
                occurred_at: generation.completed_at,
            })
            .collect();

        let mut tx = self
            .runtime
            .project_write(ctx, cycle.org_id, cycle.project_id, Action::ProjectManage)
            .await?;
        tx.insert(&row).await?;
        if let Some(store) = lesson_store
            && cycle.generations.iter().any(publishes_lessons)
        {
            // A rename or delete while the model ran must not retarget a
            // configured store name, even if a replacement now exists.
            tx.lock(KIND_MEMORY_STORE, &store.id.encode())
                .await?
                .filter(|s| {
                    s.org_id == row.org_id
                        && s.project_id == row.project_id
                        && s.name == cycle.policy.lesson_memory_store
                })
                .ok_or_else(|| {
                    DomainError::conflict("lesson memory store changed during learning")
                })?;
            for generation in cycle.generations.iter().filter(|g| publishes_lessons(g)) {
                let path = format!("lessons/{}/gen-{}.md", cycle.id, generation.generation);
                tx.stage_memory_file(
                    store.id,
                    &path,
                    MemoryFileWrite {
                        content: lesson_text(generation),
                        expected_digest: None,
                        force: false,
                        append: false,
                        agent_mount: None,
                    },
                    cycle.completed_at,
                )
                .await?;
            }
        }
        self.audit.commit_with_audit(tx, entries).await
    }
}

fn publishes_lessons(generation: &LearningGenerationRecord) -> bool {
    generation.outcome.is_promoted() && !generation.untrusted_lessons
}

fn lesson_text(generation: &LearningGenerationRecord) -> Bytes {
    let rules = generation
        .lessons_distilled
        .iter()
        .map(|lesson| {
            format!(
                "## {}\n- Root cause: {}\n- Rule: {}\n",
                lesson.failure_pattern, lesson.root_cause, lesson.corrective_instruction,
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Bytes::from(format!(
        "# Learned Lessons (Generation {})\n\n{rules}",
        generation.generation
    ))
}
