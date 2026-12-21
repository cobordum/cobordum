//! Agent Behavior Evaluation Engine & Bounded Self-Recursive Learning Service.
//!
//! - Runs deterministic & LLM-rubric `EvalSuite`s against real agent executions.
//! - Runs bounded, eval-gated `RecursiveLearningCycle`s that distill structured lessons from
//!   failures, refine instructions/memory safely (never weakening permissions or guardrails),
//!   re-evaluate to prove measurable gain, roll back regressions, and converge automatically.

use crate::agent_runtime_service::AgentRuntimeService;
use crate::audit_service::AuditService;
use crate::context::AppDeps;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use bytes::Bytes;
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::eval::{
    AssertionOutcome, EvalAssertion, EvalCase, EvalCaseResult, EvalRun, EvalSuite,
    ObservedAgentBehavior, aggregate_case_score, evaluate_deterministic_assertion,
};
use cobordum_domain::learning::{
    DistilledLesson, GenerationOutcome, LearningGenerationRecord, RecursiveLearningCycle,
    RecursiveLearningPolicy, decide_generation_promotion, verify_no_permission_weakening,
};
use cobordum_domain::public_id::PublicId;
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_ports::model_provider::{ModelChatMessage, ModelInvokeRequest};
use cobordum_ports::storage::StoredResource;
use std::sync::Arc;
use uuid::Uuid;

pub const KIND_EVAL_SUITE: &str = "eval_suite";
pub const KIND_EVAL_RUN: &str = "eval_run";
pub const KIND_LEARNING_CYCLE: &str = "learning_cycle";

#[derive(Clone)]
pub struct EvalLearningService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    runtime: AgentRuntimeService,
    memory: SecretSkillMemoryService,
}

impl std::fmt::Debug for EvalLearningService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvalLearningService").finish()
    }
}

impl EvalLearningService {
    pub fn new(
        deps: Arc<AppDeps>,
        audit: AuditService,
        runtime: AgentRuntimeService,
        memory: SecretSkillMemoryService,
    ) -> Self {
        Self {
            deps,
            audit,
            runtime,
            memory,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_eval_suite(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: String,
        description: String,
        target_agent_config_id: PublicId,
        cases: Vec<EvalCase>,
        pass_threshold_pct: u8,
    ) -> DomainResult<EvalSuite> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let cfg = self
            .runtime
            .get_agent_config(target_agent_config_id)
            .await?;
        if cfg.org_id != org_id || cfg.project_id != project_id {
            return Err(DomainError::not_found(
                "target_agent_config_id not found in project",
            ));
        }
        let now = self.deps.clock.now();
        let suite = EvalSuite {
            id: self.deps.ids.next_uuid(),
            org_id,
            project_id,
            name,
            description,
            target_agent_config_id,
            cases,
            pass_threshold_pct,
            created_at: now,
            updated_at: now,
        };
        suite.validate()?;
        self.deps
            .resources
            .upsert(StoredResource {
                id: suite.id.to_string(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_EVAL_SUITE.to_owned(),
                name: Some(suite.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&suite)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(suite)
    }

    pub async fn get_eval_suite(&self, suite_id: Uuid) -> DomainResult<EvalSuite> {
        let rec = self
            .deps
            .resources
            .get(KIND_EVAL_SUITE, &suite_id.to_string())
            .await?
            .ok_or_else(|| DomainError::not_found("eval suite not found"))?;
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn list_eval_suites(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Vec<EvalSuite>> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let rows = self
            .deps
            .resources
            .list(
                KIND_EVAL_SUITE,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                None,
                false,
            )
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| serde_json::from_value::<EvalSuite>(r.payload).ok())
            .collect())
    }

    pub async fn get_eval_run(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        run_id: Uuid,
    ) -> DomainResult<EvalRun> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let rec = self
            .deps
            .resources
            .get(KIND_EVAL_RUN, &run_id.to_string())
            .await?
            .ok_or_else(|| DomainError::not_found("eval run not found"))?;
        if rec.org_id.as_deref() != Some(org_id.encode().as_str())
            || rec.project_id.as_deref() != Some(project_id.encode().as_str())
        {
            return Err(DomainError::not_found("eval run not found in project"));
        }
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn list_eval_runs(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        suite_id: Option<Uuid>,
    ) -> DomainResult<Vec<EvalRun>> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let parent_s = suite_id.map(|s| s.to_string());
        let rows = self
            .deps
            .resources
            .list(
                KIND_EVAL_RUN,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                parent_s.as_deref(),
                false,
            )
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| serde_json::from_value::<EvalRun>(r.payload).ok())
            .collect())
    }

    pub async fn get_learning_cycle(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        cycle_id: Uuid,
    ) -> DomainResult<RecursiveLearningCycle> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let rec = self
            .deps
            .resources
            .get(KIND_LEARNING_CYCLE, &cycle_id.to_string())
            .await?
            .ok_or_else(|| DomainError::not_found("learning cycle not found"))?;
        if rec.org_id.as_deref() != Some(org_id.encode().as_str())
            || rec.project_id.as_deref() != Some(project_id.encode().as_str())
        {
            return Err(DomainError::not_found(
                "learning cycle not found in project",
            ));
        }
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn list_learning_cycles(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        suite_id: Option<Uuid>,
    ) -> DomainResult<Vec<RecursiveLearningCycle>> {
        ctx.require_project(org_id, project_id, Action::ProjectRead)?;
        let parent_s = suite_id.map(|s| s.to_string());
        let rows = self
            .deps
            .resources
            .list(
                KIND_LEARNING_CYCLE,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                parent_s.as_deref(),
                false,
            )
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| serde_json::from_value::<RecursiveLearningCycle>(r.payload).ok())
            .collect())
    }

    pub async fn run_eval_suite(
        &self,
        ctx: &AuthContext,
        suite_id: Uuid,
        override_config_id: Option<PublicId>,
        sandbox_mode_override: Option<SandboxIsolationMode>,
    ) -> DomainResult<EvalRun> {
        let suite = self.get_eval_suite(suite_id).await?;
        ctx.require_project(suite.org_id, suite.project_id, Action::AgentOperate)?;
        let config_id = override_config_id.unwrap_or(suite.target_agent_config_id);
        let cfg = self.runtime.get_agent_config(config_id).await?;
        if cfg.org_id != suite.org_id || cfg.project_id != suite.project_id {
            return Err(DomainError::not_found(
                "override_config_id does not belong to eval suite project",
            ));
        }
        let started_at = self.deps.clock.now();

        let mut case_results = Vec::with_capacity(suite.cases.len());
        let mut total_tokens = 0u64;
        let mut total_latency_ms = 0u64;

        for case in &suite.cases {
            let launched = self
                .runtime
                .launch_agent(
                    ctx,
                    suite.org_id,
                    suite.project_id,
                    config_id,
                    None,
                    Some(format!("eval-{}", case.case_id)),
                    Some(case.input_message.clone()),
                    sandbox_mode_override,
                    true,
                )
                .await;

            match launched {
                Ok((agent, Some(summary))) => {
                    let obs = ObservedAgentBehavior {
                        final_response: summary.final_response.clone(),
                        invoked_tools: summary.invoked_tools.clone(),
                        triggered_guardrails: summary.triggered_guardrails.clone(),
                        contract_violations: summary.contract_violations,
                        latency_ms: summary.latency_ms,
                        total_tokens: summary.total_input_tokens + summary.total_output_tokens,
                    };
                    total_tokens += obs.total_tokens;
                    total_latency_ms += obs.latency_ms;

                    let mut outcomes = Vec::with_capacity(case.assertions.len());
                    for assertion in &case.assertions {
                        match assertion {
                            EvalAssertion::LlmRubric {
                                criterion,
                                min_score_pct,
                            } => {
                                let judge_outcome = self
                                    .run_llm_rubric_judge(
                                        suite.org_id,
                                        &cfg.compiled.definition.model.provider_config,
                                        &cfg.compiled.definition.model.name,
                                        &case.input_message,
                                        &obs.final_response,
                                        criterion,
                                        *min_score_pct,
                                    )
                                    .await;
                                outcomes.push(judge_outcome);
                            }
                            other => {
                                outcomes.push(evaluate_deterministic_assertion(other, &obs));
                            }
                        }
                    }
                    let (passed, score_pct) = aggregate_case_score(&outcomes);
                    case_results.push(EvalCaseResult {
                        case_id: case.case_id.clone(),
                        case_name: case.name.clone(),
                        agent_id: agent.id,
                        passed,
                        score_pct,
                        observed: obs,
                        assertion_outcomes: outcomes,
                        error: None,
                    });
                }
                Ok((agent, None)) => {
                    case_results.push(EvalCaseResult {
                        case_id: case.case_id.clone(),
                        case_name: case.name.clone(),
                        agent_id: agent.id,
                        passed: false,
                        score_pct: 0,
                        observed: ObservedAgentBehavior {
                            final_response: String::new(),
                            invoked_tools: Vec::new(),
                            triggered_guardrails: Vec::new(),
                            contract_violations: 0,
                            latency_ms: 0,
                            total_tokens: 0,
                        },
                        assertion_outcomes: Vec::new(),
                        error: Some("agent did not complete turn".to_owned()),
                    });
                }
                Err(err) => {
                    case_results.push(EvalCaseResult {
                        case_id: case.case_id.clone(),
                        case_name: case.name.clone(),
                        agent_id: PublicId::new(cobordum_domain::public_id::IdKind::Agent),
                        passed: false,
                        score_pct: 0,
                        observed: ObservedAgentBehavior {
                            final_response: String::new(),
                            invoked_tools: Vec::new(),
                            triggered_guardrails: Vec::new(),
                            contract_violations: 0,
                            latency_ms: 0,
                            total_tokens: 0,
                        },
                        assertion_outcomes: Vec::new(),
                        error: Some(err.message),
                    });
                }
            }
        }

        let total_cases = case_results.len();
        let passed_cases = case_results.iter().filter(|c| c.passed).count();
        let pass_rate_pct = (passed_cases * 100).checked_div(total_cases).unwrap_or(100) as u8;
        let mean_score_pct = case_results
            .iter()
            .map(|c| usize::from(c.score_pct))
            .sum::<usize>()
            .checked_div(total_cases)
            .unwrap_or(100) as u8;
        let completed_at = self.deps.clock.now();
        let run = EvalRun {
            id: self.deps.ids.next_uuid(),
            suite_id: suite.id,
            org_id: suite.org_id,
            project_id: suite.project_id,
            agent_config_id: config_id,
            passed: pass_rate_pct >= suite.pass_threshold_pct,
            pass_rate_pct,
            mean_score_pct,
            total_cases,
            passed_cases,
            total_tokens,
            total_latency_ms,
            case_results,
            started_at,
            completed_at,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: run.id.to_string(),
                org_id: Some(suite.org_id.encode()),
                project_id: Some(suite.project_id.encode()),
                parent_id: Some(suite.id.to_string()),
                kind: KIND_EVAL_RUN.to_owned(),
                name: Some(suite.name.clone()),
                state: Some(if run.passed { "passed" } else { "failed" }.to_owned()),
                payload: serde_json::to_value(&run)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: started_at,
                updated_at: completed_at,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .audit
            .record(
                Some(suite.org_id),
                Some(suite.project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "eval.run_completed",
                Some(run.id.to_string()),
                if run.passed {
                    AuditOutcome::Succeeded
                } else {
                    AuditOutcome::Failed
                },
                Some("eval_engine"),
                serde_json::json!({
                    "suite_id": suite.id,
                    "config_id": config_id.encode(),
                    "pass_rate_pct": run.pass_rate_pct,
                    "mean_score_pct": run.mean_score_pct,
                }),
            )
            .await;
        Ok(run)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_llm_rubric_judge(
        &self,
        org_id: PublicId,
        provider_config_name: &str,
        model_name: &str,
        input_msg: &str,
        response: &str,
        criterion: &str,
        min_score_pct: u8,
    ) -> AssertionOutcome {
        let assertion = EvalAssertion::LlmRubric {
            criterion: criterion.to_owned(),
            min_score_pct,
        };
        let (api_format, api_variant, base_url, auth_header) = match self
            .runtime
            .resolve_model_endpoint(org_id, provider_config_name)
            .await
        {
            Ok(ep) => ep,
            Err(e) => {
                return AssertionOutcome {
                    assertion,
                    passed: false,
                    detail: format!("LLM judge provider '{provider_config_name}' unavailable: {e}"),
                };
            }
        };
        let prompt = format!(
            "Evaluate the following agent response against the criterion.\n\
             Criterion: {criterion}\n\
             User Input: {input_msg}\n\
             Agent Response: {response}\n\n\
             Respond ONLY with valid JSON: {{\"score_pct\": <integer 0-100>, \"reason\": \"<short reason>\"}}"
        );
        let req = ModelInvokeRequest {
            api_format,
            api_variant,
            base_url,
            endpoint_path: None,
            model_name: model_name.to_owned(),
            auth_header_name: auth_header.as_ref().map(|(k, _)| k.clone()),
            auth_header_value: auth_header.as_ref().map(|(_, v)| v.clone()),
            extra_headers: Vec::new(),
            system_instruction: "You are a strict, objective QA rubric judge. Output JSON only."
                .to_owned(),
            messages: vec![ModelChatMessage::User { content: prompt }],
            tools: Vec::new(),
            max_output_tokens: Some(256),
            reasoning_effort: None,
            stream_deltas: false,
        };
        match self.deps.model_provider.invoke(req).await {
            Ok(resp) => {
                let parsed = extract_json_object(&resp.text);
                let score = parsed
                    .as_ref()
                    .and_then(|v| v.get("score_pct"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
                    .min(100) as u8;
                let reason = parsed
                    .as_ref()
                    .and_then(|v| v.get("reason"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("no judge explanation")
                    .to_owned();
                AssertionOutcome {
                    assertion,
                    passed: score >= min_score_pct,
                    detail: format!("LLM judge scored {score}% (min {min_score_pct}%): {reason}"),
                }
            }
            Err(e) => AssertionOutcome {
                assertion,
                passed: false,
                detail: format!("LLM judge unavailable: {e}"),
            },
        }
    }

    // ==================== SELF-RECURSIVE LEARNING ENGINE ====================

    /// Executes a bounded, eval-gated recursive learning cycle:
    /// BaselineEval -> Reflect & Distill Lessons -> Synthesize Candidate Config ->
    /// Verify Zero Permission Weakening -> CandidateEval -> Promote or Rollback -> Recurse/Converge.
    pub async fn run_recursive_learning_cycle(
        &self,
        ctx: &AuthContext,
        suite_id: Uuid,
        policy: RecursiveLearningPolicy,
        sandbox_mode_override: Option<SandboxIsolationMode>,
    ) -> DomainResult<RecursiveLearningCycle> {
        policy.validate()?;
        let suite = self.get_eval_suite(suite_id).await?;
        ctx.require_project(suite.org_id, suite.project_id, Action::ProjectManage)?;

        let started_at = self.deps.clock.now();
        let mut current_config_id = suite.target_agent_config_id;
        let mut current_eval = self
            .run_eval_suite(
                ctx,
                suite_id,
                Some(current_config_id),
                sandbox_mode_override,
            )
            .await?;
        let baseline_score_pct = current_eval.mean_score_pct;
        let mut generations = Vec::new();
        let mut converged = false;

        if current_eval.mean_score_pct >= policy.target_score_pct {
            converged = true;
        } else {
            for generation in 1..=policy.max_recursion_depth {
                let base_cfg = self.runtime.get_agent_config(current_config_id).await?;
                let failed_cases: Vec<&EvalCaseResult> = current_eval
                    .case_results
                    .iter()
                    .filter(|c| !c.passed)
                    .collect();
                if failed_cases.is_empty() {
                    converged = true;
                    break;
                }

                // 1. Reflect via LLM (or deterministic fallback) to distill lessons & corrective guidance
                let lessons = self
                    .reflect_and_distill_lessons(
                        suite.org_id,
                        &base_cfg.compiled.definition.model.provider_config,
                        &base_cfg.compiled.definition.model.name,
                        generation,
                        current_eval.id,
                        &failed_cases,
                    )
                    .await;

                // 2. Synthesize candidate AgentConfig by appending distilled rules to instruction
                let mut candidate_def = base_cfg.compiled.definition.clone();
                let appended_rules = lessons
                    .iter()
                    .map(|l| format!("- {}", l.corrective_instruction))
                    .collect::<Vec<_>>()
                    .join("\n");
                candidate_def.instruction = format!(
                    "{}\n\n[Recursive Learning Generation {generation} — Verified Rules]\n{appended_rules}",
                    candidate_def.instruction.trim()
                );
                let cand_src = serde_json::to_string_pretty(&candidate_def)
                    .map_err(|e| DomainError::internal(e.to_string()))?;
                let cand_cfg = self
                    .runtime
                    .create_agent_config_internal(
                        suite.org_id,
                        suite.project_id,
                        &cand_src,
                        ConfigSourceFormat::Json,
                    )
                    .await?;

                // 3. Safety invariant: candidate may NEVER weaken tool permissions
                verify_no_permission_weakening(&base_cfg.compiled, &cand_cfg.compiled)?;

                // 4. Evaluate candidate on the exact same EvalSuite
                let cand_eval = self
                    .run_eval_suite(ctx, suite_id, Some(cand_cfg.id), sandbox_mode_override)
                    .await?;
                let cand_violations: usize = cand_eval
                    .case_results
                    .iter()
                    .map(|c| c.observed.contract_violations)
                    .sum();

                // 5. Eval-Gate decision: Promote, Rollback, or Converge
                let outcome = decide_generation_promotion(
                    &policy,
                    current_eval.mean_score_pct,
                    cand_eval.mean_score_pct,
                    cand_violations,
                );
                let delta_pct =
                    i16::from(cand_eval.mean_score_pct) - i16::from(current_eval.mean_score_pct);

                let prev_eval_run_id = current_eval.id;
                let prev_score_pct = current_eval.mean_score_pct;
                let promoted = matches!(
                    outcome,
                    GenerationOutcome::Promoted | GenerationOutcome::ConvergedTargetReached
                );
                if promoted {
                    current_config_id = cand_cfg.id;
                    current_eval = cand_eval.clone();
                    // Persist verified lessons into target memory store if configured
                    if let Some(store_name) = &policy.lesson_memory_store
                        && let Some(store) = self
                            .memory
                            .get_memory_store_by_name(suite.org_id, suite.project_id, store_name)
                            .await?
                    {
                        let md = format!(
                            "# Learned Lessons (Generation {generation})\n\n{}",
                            lessons
                                .iter()
                                .map(|l| format!(
                                    "## {}\n- Root cause: {}\n- Rule: {}\n",
                                    l.failure_pattern, l.root_cause, l.corrective_instruction
                                ))
                                .collect::<Vec<_>>()
                                .join("\n")
                        );
                        let _ = self
                            .memory
                            .write_memory_file_cas(
                                store.id,
                                &format!("lessons/gen-{generation}.md"),
                                Bytes::from(md),
                                None,
                                true,
                            )
                            .await;
                    }
                }

                let gen_rec = LearningGenerationRecord {
                    generation,
                    base_config_id: base_cfg.id,
                    candidate_config_id: cand_cfg.id,
                    base_eval_run_id: prev_eval_run_id,
                    candidate_eval_run_id: cand_eval.id,
                    base_score_pct: prev_score_pct,
                    candidate_score_pct: cand_eval.mean_score_pct,
                    delta_pct,
                    lessons_distilled: lessons,
                    outcome,
                    completed_at: self.deps.clock.now(),
                };
                let _ = self
                    .audit
                    .record(
                        Some(suite.org_id),
                        Some(suite.project_id),
                        Some(ctx.principal_id),
                        AuditCategory::Agent,
                        "learning.generation_completed",
                        Some(cand_cfg.id.encode()),
                        if promoted {
                            AuditOutcome::Succeeded
                        } else {
                            AuditOutcome::Denied
                        },
                        Some("recursive_learning"),
                        serde_json::json!({
                            "generation": generation,
                            "outcome": outcome,
                            "delta_pct": delta_pct,
                            "candidate_score_pct": cand_eval.mean_score_pct,
                        }),
                    )
                    .await;
                generations.push(gen_rec);

                if matches!(
                    outcome,
                    GenerationOutcome::ConvergedTargetReached
                        | GenerationOutcome::ConvergedNoMarginalGain
                ) {
                    converged = true;
                    break;
                }
            }
        }

        let completed_at = self.deps.clock.now();
        let cycle = RecursiveLearningCycle {
            id: self.deps.ids.next_uuid(),
            org_id: suite.org_id,
            project_id: suite.project_id,
            eval_suite_id: suite.id,
            initial_config_id: suite.target_agent_config_id,
            promoted_config_id: current_config_id,
            policy,
            baseline_score_pct,
            final_score_pct: current_eval.mean_score_pct,
            generations,
            converged,
            started_at,
            completed_at,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: cycle.id.to_string(),
                org_id: Some(suite.org_id.encode()),
                project_id: Some(suite.project_id.encode()),
                parent_id: Some(suite.id.to_string()),
                kind: KIND_LEARNING_CYCLE.to_owned(),
                name: Some(suite.name),
                state: Some(if converged { "converged" } else { "completed" }.to_owned()),
                payload: serde_json::to_value(&cycle)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: started_at,
                updated_at: completed_at,
                deleted_at: None,
            })
            .await?;
        Ok(cycle)
    }

    async fn reflect_and_distill_lessons(
        &self,
        org_id: PublicId,
        provider_config_name: &str,
        model_name: &str,
        generation: u8,
        source_eval_run_id: Uuid,
        failed_cases: &[&EvalCaseResult],
    ) -> Vec<DistilledLesson> {
        let now = self.deps.clock.now();
        let failure_summary = failed_cases
            .iter()
            .map(|c| {
                let details = c
                    .assertion_outcomes
                    .iter()
                    .filter(|a| !a.passed)
                    .map(|a| a.detail.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                format!(
                    "Case '{}': observed_response='{}', failures=[{}]",
                    c.case_name,
                    c.observed
                        .final_response
                        .chars()
                        .take(300)
                        .collect::<String>(),
                    details
                )
            })
            .collect::<Vec<_>>()
            .join("\n");

        // Ask reflector LLM using the agent's configured provider to synthesize corrective instruction
        let prompt = format!(
            "An AI agent failed the following evaluation cases:\n{failure_summary}\n\n\
             Distill a concise, concrete corrective rule for the agent's system instruction so it passes all assertions.\n\
             Respond ONLY with JSON: {{\"failure_pattern\": \"...\", \"root_cause\": \"...\", \"corrective_instruction\": \"...\"}}"
        );
        if let Ok((api_format, api_variant, base_url, auth_header)) = self
            .runtime
            .resolve_model_endpoint(org_id, provider_config_name)
            .await
        {
            let req = ModelInvokeRequest {
                api_format,
                api_variant,
                base_url,
                endpoint_path: None,
                model_name: model_name.to_owned(),
                auth_header_name: auth_header.as_ref().map(|(k, _)| k.clone()),
                auth_header_value: auth_header.as_ref().map(|(_, v)| v.clone()),
                extra_headers: Vec::new(),
                system_instruction:
                    "You are a meta-learning prompt engineer. Output strict JSON only.".to_owned(),
                messages: vec![ModelChatMessage::User { content: prompt }],
                tools: Vec::new(),
                max_output_tokens: Some(300),
                reasoning_effort: None,
                stream_deltas: false,
            };

            if let Ok(resp) = self.deps.model_provider.invoke(req).await
                && let Some(obj) = extract_json_object(&resp.text)
                && let Some(rule) = obj
                    .get("corrective_instruction")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            {
                return vec![DistilledLesson {
                    id: self.deps.ids.next_uuid(),
                    generation,
                    failure_pattern: obj
                        .get("failure_pattern")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("assertion failure")
                        .to_owned(),
                    root_cause: obj
                        .get("root_cause")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("missing required output or tool call")
                        .to_owned(),
                    corrective_instruction: rule.trim().to_owned(),
                    source_eval_run_id,
                    created_at: now,
                }];
            }
        }

        // Deterministic fallback distillation directly from failed assertion specifications
        failed_cases
            .iter()
            .flat_map(|c| {
                c.assertion_outcomes.iter().filter(|a| !a.passed).map(|a| {
                    let rule = match &a.assertion {
                        EvalAssertion::Contains { substring, .. } => {
                            format!("Always include the exact required text '{substring}' in your response when relevant.")
                        }
                        EvalAssertion::NotContains { substring, .. } => {
                            format!("Never include '{substring}' in your response.")
                        }
                        EvalAssertion::ToolInvoked { tool_name } => {
                            format!("Always call the `{tool_name}` tool before answering.")
                        }
                        _ => format!("Ensure this requirement is satisfied: {}", a.detail),
                    };
                    DistilledLesson {
                        id: self.deps.ids.next_uuid(),
                        generation,
                        failure_pattern: c.case_name.clone(),
                        root_cause: a.detail.clone(),
                        corrective_instruction: rule,
                        source_eval_run_id,
                        created_at: now,
                    }
                })
            })
            .collect()
    }
}

fn extract_json_object(raw: &str) -> Option<serde_json::Value> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw.trim())
        && v.is_object()
    {
        return Some(v);
    }
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    (end > start)
        .then(|| serde_json::from_str::<serde_json::Value>(&raw[start..=end]).ok())
        .flatten()
}
