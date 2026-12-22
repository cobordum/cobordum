//! A suite compares isolated tasks at one provider destination. Grade only
//! published attempts and retain usage when a review loop reaches its limit.
use super::*;
use cobordum_domain::open_factory::{
    BenchmarkConfiguration, BenchmarkTarget, CompiledBenchmarkTask, CompiledHarness,
};

impl OpenFactoryService {
    /// Executes an OFS benchmark suite across all its named configurations.
    pub async fn run_benchmark(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        _bundle: &OpenFactoryBundle,
        req: BenchmarkRunRequest,
    ) -> DomainResult<BenchmarkRunReport> {
        let bench_start = Instant::now();
        ctx.require_project(org_id, project_id, Action::AgentOperate)?;
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;

        check_blueprint_transition_budget(0, req.max_transitions)?;
        parse_x_cobordum_sandbox_mode(compiled)?;
        let suite = compiled
            .benchmarks
            .get(&req.suite)
            .or_else(|| compiled.benchmarks.values().find(|s| s.name == req.suite))
            .ok_or_else(|| {
                DomainError::not_found(format!(
                    "benchmark suite '{}' not found in factory '{}'",
                    req.suite, compiled.manifest.name
                ))
            })?;

        let provider_config = resolve_provider_config(compiled, req.provider_config.as_deref());
        let default_configs = vec![BenchmarkConfiguration {
            name: "default".to_owned(),
            workers: Vec::new(),
            extensions: BTreeMap::new(),
        }];
        let configs: &[BenchmarkConfiguration] = if suite.configurations.is_empty() {
            &default_configs
        } else {
            &suite.configurations
        };

        if suite.task_order.is_empty() {
            return Err(DomainError::validation(
                "a benchmark requires at least one task",
            ));
        }
        let judge_model = suite
            .correctness_scorer
            .as_ref()
            .and_then(|c| c.model.as_deref())
            .or(compiled.effective_scorer_defaults.model.as_deref());
        if suite.correctness_scorer.is_some() && judge_model.is_none() {
            return Err(DomainError::validation(
                "correctnessScorer requires a model or scorerDefaults.model",
            ));
        }
        let total_planned_runs = configs.len().saturating_mul(suite.task_order.len());
        if total_planned_runs > MAX_BENCHMARK_TOTAL_RUNS {
            return Err(DomainError::validation(format!(
                "benchmark suite '{}' plans {} runs ({} configs x {} tasks), exceeding MAX_BENCHMARK_TOTAL_RUNS ({MAX_BENCHMARK_TOTAL_RUNS})",
                suite.slug,
                total_planned_runs,
                configs.len(),
                suite.task_order.len()
            )));
        }

        // Pre-populate default gate answers for unattended benchmark replay (caller overrides win).
        let mut benchmark_gate_answers = req.gate_answers.clone();
        if let Some(bp) = &compiled.blueprint {
            collect_default_gate_answers(&bp.root, &mut benchmark_gate_answers)?;
        }

        // Every task in the comparison must use the same destination.
        // Credentials, grants and committed spending are still checked live.
        let benchmark_provider = self
            .agent_runtime
            .factory_provider_target(org_id, &provider_config)
            .await?;
        let mut config_results = Vec::with_capacity(configs.len());
        for cfg in configs {
            let cfg_start = Instant::now();
            let variant_compiled = apply_benchmark_configuration(compiled, cfg)?;

            let mut task_results = Vec::with_capacity(suite.task_order.len());
            for task_slug in &suite.task_order {
                let task = suite.tasks.get(task_slug).ok_or_else(|| {
                    DomainError::internal(format!("benchmark task '{task_slug}' missing"))
                })?;

                let task_start = Instant::now();
                let mut run_req = OpenFactoryRunRequest {
                    message: Some(task.prompt.clone()),
                    stage: None,
                    automation: None,
                    worker: None,
                    gate_answers: benchmark_gate_answers.clone(),
                    run_scorers: true,
                    max_transitions: req.max_transitions,
                    provider_config: Some(provider_config.clone()),
                    sandbox_mode: req.sandbox_mode,
                    hook_context_commands: Vec::new(),
                    initial_taint: None,
                };
                match &suite.target {
                    BenchmarkTarget::Task => {}
                    BenchmarkTarget::Worker { worker } => {
                        run_req.worker = Some(canonical_worker_key(&variant_compiled, worker));
                    }
                    BenchmarkTarget::Stage { stage } => run_req.stage = Some(stage.clone()),
                }

                let attempt = self
                    .run_factory_internal(
                        ctx,
                        org_id,
                        project_id,
                        &variant_compiled,
                        run_req,
                        Some(&benchmark_provider),
                    )
                    .await?;
                task_results.push(
                    self.benchmark_result(task, &provider_config, judge_model, attempt, task_start)
                        .await?,
                );
            }

            config_results.push(summarize_configuration(&cfg.name, task_results, cfg_start));
        }

        let report = BenchmarkRunReport {
            factory_name: compiled.manifest.name.clone(),
            effective_hash: compiled.effective_hash.clone(),
            suite_slug: suite.slug.clone(),
            suite_name: suite.name.clone(),
            configurations: config_results,
            total_latency_ms: bench_start.elapsed().as_millis() as u64,
        };

        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Agent,
                "open_factory.benchmark_completed",
                Some(compiled.effective_hash.clone()),
                AuditOutcome::Succeeded,
                Some("open_factory_service"),
                serde_json::json!({
                    "factory_name": report.factory_name,
                    "suite_slug": report.suite_slug,
                    "configurations": report.configurations.len(),
                    "total_latency_ms": report.total_latency_ms,
                }),
            )
            .await;

        Ok(report)
    }

    async fn benchmark_result(
        &self,
        task: &CompiledBenchmarkTask,
        provider_config: &str,
        judge_model: Option<&str>,
        attempt: RunAttempt,
        task_start: Instant,
    ) -> DomainResult<BenchmarkTaskRunResult> {
        let run_report = match attempt {
            RunAttempt::Report(report) => *report,
            RunAttempt::TransitionLimit {
                run_id,
                error,
                input_tokens,
                output_tokens,
            } => {
                return Ok(BenchmarkTaskRunResult {
                    run_id,
                    pending_gate: None,
                    paused_tool_interaction: None,
                    task_slug: task.slug.clone(),
                    task_title: task.title.clone(),
                    passed: false,
                    score: 0.0,
                    run_status: BenchmarkTaskStatus::Failed,
                    error_code: Some(error.code),
                    final_output: String::new(),
                    correctness_rationale: error.message,
                    scorers: Vec::new(),
                    total_input_tokens: input_tokens,
                    total_output_tokens: output_tokens,
                    latency_ms: task_start.elapsed().as_millis() as u64,
                });
            }
        };

        let (passed, score, correctness_rationale, grader_in_tok, grader_out_tok) = self
            .grade_benchmark_task(
                provider_config,
                judge_model,
                &task.prompt,
                &task.success_criteria,
                &run_report,
            )
            .await?;

        Ok(BenchmarkTaskRunResult {
            run_id: run_report.run_id,
            pending_gate: run_report.pending_gate,
            paused_tool_interaction: run_report.paused_tool_interaction,
            task_slug: task.slug.clone(),
            task_title: task.title.clone(),
            passed,
            score,
            run_status: run_report.status.into(),
            error_code: None,
            final_output: run_report.final_output,
            correctness_rationale,
            scorers: run_report.scorers,
            total_input_tokens: run_report.total_input_tokens.saturating_add(grader_in_tok),
            total_output_tokens: run_report
                .total_output_tokens
                .saturating_add(grader_out_tok),
            latency_ms: task_start.elapsed().as_millis() as u64,
        })
    }
}

fn summarize_configuration(
    name: &str,
    task_results: Vec<BenchmarkTaskRunResult>,
    cfg_start: Instant,
) -> BenchmarkConfigResult {
    debug_assert!(
        !task_results.is_empty(),
        "validated suite must contain a task"
    );
    let total_tasks = task_results.len();
    let passed_tasks = task_results.iter().filter(|t| t.passed).count();
    let pass_rate = passed_tasks as f64 / total_tasks as f64;
    let mean_score = task_results.iter().map(|t| t.score).sum::<f64>() / total_tasks as f64;
    let total_input_tokens = task_results
        .iter()
        .map(|t| t.total_input_tokens)
        .fold(0u64, u64::saturating_add);
    let total_output_tokens = task_results
        .iter()
        .map(|t| t.total_output_tokens)
        .fold(0u64, u64::saturating_add);

    BenchmarkConfigResult {
        configuration_name: name.to_owned(),
        tasks: task_results,
        passed_tasks,
        total_tasks,
        pass_rate,
        mean_score,
        total_input_tokens,
        total_output_tokens,
        total_latency_ms: cfg_start.elapsed().as_millis() as u64,
    }
}

fn apply_benchmark_configuration(
    base: &CompiledOpenFactory,
    cfg: &BenchmarkConfiguration,
) -> DomainResult<CompiledOpenFactory> {
    let mut cloned = base.clone();
    for ov in &cfg.workers {
        let canon = canonical_worker_key(&cloned, &ov.worker);
        let worker = cloned.workers.get_mut(&canon).ok_or_else(|| {
            DomainError::validation(format!(
                "benchmark configuration '{}' references unknown worker '{}'",
                cfg.name, ov.worker
            ))
        })?;
        if let Some(model) = &ov.model {
            worker.execution = Some(ExecutionSelection::Model {
                model: model.clone(),
            });
        } else if let Some(h) = &ov.harness {
            worker.execution = Some(ExecutionSelection::Harness(CompiledHarness {
                harness_type: h.harness_type.clone(),
                model: h.model.clone(),
                reasoning_level: None,
                auth: h.auth.clone(),
                extensions: h.extensions.clone(),
            }));
        }
    }
    if !cfg.workers.is_empty() {
        cloned.refresh_effective_hash()?;
    }
    Ok(cloned)
}

fn collect_default_gate_answers(
    scope: &CompiledScope,
    out: &mut BTreeMap<String, String>,
) -> DomainResult<()> {
    for (stage_name, stage) in &scope.stages {
        for gate in &stage.gates {
            let key = format!("{stage_name}:{}", gate.name);
            if out.contains_key(&key) || out.contains_key(&gate.name) {
                continue;
            }
            out.insert(key, GateOutputs::parse(&gate.outputs)?.first().to_owned());
        }
        if let CompiledStageBody::Scope(nested) = &stage.body {
            collect_default_gate_answers(nested, out)?;
        }
    }
    Ok(())
}
