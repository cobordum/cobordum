//! Auxiliary model calls share the agent runtime's grant, budget and usage
//! checks. Only explicit final answers can authorize a route or grade a task.
use super::*;
use cobordum_domain::events::ModelOutputStopReason;
use cobordum_ports::model_provider::ModelInvokeResponse;

pub(super) fn is_gradable(stages: &[StageExecutionRecord]) -> bool {
    !stages.is_empty()
        && stages
            .iter()
            .all(|s| !s.denied() && !s.output.trim().is_empty())
}

fn selected_by_sample(rate_percent: f64, draw: u32) -> bool {
    f64::from(draw) * 100.0 < rate_percent * (f64::from(u32::MAX) + 1.0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Classification {
    label: String,
    #[serde(default)]
    rationale: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorrectnessGrade {
    passed: bool,
    score: f64,
    #[serde(default)]
    rationale: String,
}

fn parse_correctness_grade(text: &str) -> DomainResult<CorrectnessGrade> {
    // Serde also accepts positional arrays for structs. The prompt requires
    // a named JSON object, and the score must already be in the declared range.
    if text.trim_start().starts_with('{')
        && let Ok(grade) = serde_json::from_str::<CorrectnessGrade>(text)
        && (0.0..=1.0).contains(&grade.score)
    {
        return Ok(grade);
    }
    Err(DomainError::contract_violation(
        "benchmark judge must supply a boolean passed and a score between 0 and 1",
    ))
}

fn extract_scorer_label(scorer: &CompiledScorer, raw_text: &str) -> DomainResult<(String, String)> {
    let text = raw_text.trim();
    let invalid = || {
        DomainError::contract_violation(format!(
            "scorer '{}' did not return one of its declared labels",
            scorer.name
        ))
    };
    let (label, rationale) = if text.starts_with('{') {
        let verdict = serde_json::from_str::<Classification>(text).map_err(|_| invalid())?;
        (verdict.label, verdict.rationale)
    } else {
        // Preserve the plain-label form, with no free-text or rationale scan.
        (text.to_owned(), String::new())
    };
    let matched = scorer
        .labels
        .iter()
        .find(|l| l.value == label.trim())
        .ok_or_else(invalid)?;
    Ok((matched.value.clone(), rationale))
}

impl OpenFactoryService {
    pub(super) async fn invoke_auxiliary(
        &self,
        agent_id: PublicId,
        provider_config: &str,
        model_name: &str,
        system_instruction: String,
        content: String,
    ) -> DomainResult<ModelInvokeResponse> {
        let response = self
            .agent_runtime
            .invoke_metered(
                agent_id,
                provider_config,
                model_name,
                system_instruction,
                content,
                2048,
            )
            .await?;
        if response.stop_reason != ModelOutputStopReason::EndTurn || !response.tool_calls.is_empty()
        {
            return Err(DomainError::contract_violation(
                "Open Factory auxiliary model did not return a complete final answer",
            ));
        }
        Ok(response)
    }

    pub(super) async fn run_matching_scorers(
        &self,
        state: &FactoryExecState<'_>,
    ) -> DomainResult<(Vec<ScorerRunResult>, u64, u64)> {
        let (ctx, org_id, project_id, compiled) =
            (state.ctx, state.org_id, state.project_id, state.compiled);
        let mut results = Vec::new();
        let mut scorer_in_tokens = 0u64;
        let mut scorer_out_tokens = 0u64;

        for (slug, scorer) in &compiled.scorers {
            if scorer.sampling_rate <= 0.0 {
                continue;
            }
            let relevant_stages: Vec<_> = match &scorer.target {
                ScorerTarget::Task => state.stages.iter().collect(),
                ScorerTarget::Workers { workers } => {
                    let targets: BTreeSet<_> = workers
                        .iter()
                        .map(|w| canonical_worker_key(compiled, w))
                        .collect();
                    state
                        .stages
                        .iter()
                        .filter(|s| targets.contains(&s.worker))
                        .collect()
                }
                ScorerTarget::Stages { stages } => {
                    let ranges: Vec<_> = stages
                        .iter()
                        .filter_map(|s| state.stage_spans.get(s))
                        .flatten()
                        .collect();
                    state
                        .stages
                        .iter()
                        .enumerate()
                        .filter_map(|(index, stage)| {
                            ranges
                                .iter()
                                .any(|span| span.contains(&index))
                                .then_some(stage)
                        })
                        .collect()
                }
            };
            let Some(first) = relevant_stages.first() else {
                continue;
            };
            if scorer.sampling_rate < 100.0 {
                let bytes = self.deps.ids.random_bytes(4).try_into().map_err(|_| {
                    DomainError::internal("expected four random bytes for scorer sampling")
                })?;
                if !selected_by_sample(scorer.sampling_rate, u32::from_be_bytes(bytes)) {
                    continue;
                }
            }

            // Strictly use `scorer.model` (inherited ONLY from `scorerDefaults.model`, NEVER `workerDefaults.model`!).
            let model_name = scorer.model.clone().ok_or_else(|| {
                DomainError::validation(format!(
                    "scorer '{}' has no model configured in scorer.md or scorerDefaults.model",
                    scorer.name
                ))
            })?;

            let transcript = relevant_stages
                .iter()
                .map(|s| {
                    format!(
                        "[stage={} worker={}]\n{}",
                        s.stage,
                        s.worker,
                        s.output.trim()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n\n---\n\n");

            let labels_desc = scorer
                .labels
                .iter()
                .map(|l| {
                    format!(
                        "- \"{}\" (score={}): {}",
                        l.value,
                        l.score,
                        l.description.as_deref().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");

            let resp = self.invoke_auxiliary(
                first.agent_id, &state.provider_target.name, &model_name,
                format!(
                    "You are an impartial Open Factory LLM-as-a-judge scorer named '{}'. \
                     Classify the transcript using ONLY one of the valid labels. \
                     Respond ONLY with JSON: {{\"label\": \"<one_of_valid_labels>\", \"rationale\": \"<short reason>\"}}.",
                    scorer.name
                ),
                format!("## Rubric\n{}\n\n## Valid Labels\n{}\n\n## Transcript\n{}",
                    scorer.rubric.trim(), labels_desc, transcript),
            ).await?;
            scorer_in_tokens = scorer_in_tokens.saturating_add(resp.usage.input_tokens_total);
            scorer_out_tokens = scorer_out_tokens.saturating_add(resp.usage.output_tokens_total);
            let (chosen_label, rationale) = extract_scorer_label(scorer, &resp.text)?;
            let verdict = evaluate_scorer_classification(scorer, &chosen_label)?;

            let _ = self
                .audit
                .record(
                    Some(org_id),
                    Some(project_id),
                    Some(ctx.principal_id),
                    AuditCategory::Agent,
                    "open_factory.scorer_evaluated",
                    Some(slug.clone()),
                    if verdict.passed {
                        AuditOutcome::Succeeded
                    } else {
                        AuditOutcome::Failed
                    },
                    Some("open_factory_scorer"),
                    serde_json::json!({
                        "factory_name": compiled.manifest.name,
                        "scorer_slug": slug,
                        "scorer_name": scorer.name,
                        "model": model_name,
                        "label": verdict.label,
                        "score": verdict.score,
                        "passing_score": verdict.passing_score,
                        "passed": verdict.passed,
                    }),
                )
                .await;

            results.push(ScorerRunResult {
                scorer_slug: slug.clone(),
                scorer_name: scorer.name.clone(),
                target: scorer.target.clone(),
                verdict,
                rationale,
                model: model_name,
            });
        }

        Ok((results, scorer_in_tokens, scorer_out_tokens))
    }

    pub(super) async fn grade_benchmark_task(
        &self,
        provider_config: &str,
        judge_model: Option<&str>,
        task_prompt: &str,
        success_criteria: &str,
        run_report: &OpenFactoryRunReport,
    ) -> DomainResult<(bool, f64, String, u64, u64)> {
        let pause = match run_report.status {
            OpenFactoryRunStatus::PausedOnGate => Some("awaiting a human gate answer"),
            OpenFactoryRunStatus::PausedOnToolApproval => Some("awaiting a worker response"),
            OpenFactoryRunStatus::Completed => None,
        };
        if let Some(reason) = pause {
            return Ok((false, 0.0, reason.to_owned(), 0, 0));
        }
        if !is_gradable(&run_report.stages) {
            return Ok((
                false,
                0.0,
                "task incomplete, denied or missing output".to_owned(),
                0,
                0,
            ));
        }

        if let Some(model_name) = judge_model {
            let response = self.invoke_auxiliary(
                run_report.stages[0].agent_id, provider_config, model_name,
                r#"You are a benchmark correctness judge. Grade whether the factory output satisfies the task's success criteria. Respond ONLY with JSON: {"passed": true|false, "score": 0.0..1.0, "rationale": "..."}."#.to_owned(),
                format!(
                    "Task Prompt:\n{task_prompt}\n\nSuccess Criteria:\n{success_criteria}\n\nFactory Final Output:\n{}",
                    run_report.final_output
                ),
            ).await?;
            let grade = parse_correctness_grade(&response.text)?;
            return Ok((
                grade.passed,
                grade.score,
                grade.rationale,
                response.usage.input_tokens_total,
                response.usage.output_tokens_total,
            ));
        }

        // Without a correctness judge, only whole-task scorers supply evidence.
        let tasks: Vec<_> = run_report
            .scorers
            .iter()
            .filter(|s| matches!(s.target, ScorerTarget::Task))
            .collect();
        if tasks.is_empty() {
            return Ok((
                false,
                0.0,
                "no task-level grading evidence".to_owned(),
                0,
                0,
            ));
        }
        let mean = tasks.iter().map(|s| s.verdict.score).sum::<f64>() / tasks.len() as f64;
        let passed = tasks.iter().all(|s| s.verdict.passed);
        Ok((
            passed,
            mean,
            "derived from task scorer verdicts".to_owned(),
            0,
            0,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_completed_worker_or_a_real_pause_may_leave_a_stage() {
        let mut summary = TurnRunSummary {
            turn_id: PublicId::new(IdKind::AgentTurn),
            final_response: "partial text".to_owned(),
            stop_reason: None,
            invoked_tools: Vec::new(),
            triggered_guardrails: Vec::new(),
            contract_violations: 0,
            total_input_tokens: 0,
            total_output_tokens: 0,
            latency_ms: 0,
            paused_on_interaction: None,
            paused_on_custom_tool: None,
        };
        assert!(validate_turn_outcome(&summary, "plan").is_err());
        for stop in [
            ModelOutputStopReason::ContentFilter,
            ModelOutputStopReason::Refusal,
            ModelOutputStopReason::MaxTokens,
            ModelOutputStopReason::ToolUse,
            ModelOutputStopReason::Error,
        ] {
            summary.stop_reason = Some(stop);
            assert!(validate_turn_outcome(&summary, "plan").is_err());
        }
        summary.stop_reason = Some(ModelOutputStopReason::EndTurn);
        assert!(validate_turn_outcome(&summary, "plan").is_ok());
        summary.final_response.clear();
        assert!(validate_turn_outcome(&summary, "plan").is_err());
        summary.stop_reason = None;
        summary.paused_on_interaction = Some(PublicId::new(IdKind::AgentInteraction));
        assert!(validate_turn_outcome(&summary, "plan").is_ok());
    }

    #[test]
    fn sample_uses_percentages_and_both_endpoints() {
        assert!(!selected_by_sample(0.0, 0));
        assert!(selected_by_sample(100.0, u32::MAX));
        assert!(selected_by_sample(50.0, u32::MAX / 2));
        assert!(!selected_by_sample(50.0, u32::MAX / 2 + 1));
        assert!(selected_by_sample(0.01, 0));
        assert!(!selected_by_sample(0.01, u32::MAX));
    }

    #[test]
    fn a_judge_must_explicitly_return_a_pass_and_bounded_score() {
        for invalid in [
            r#"{"passed":true}"#,
            r#"{"score":1}"#,
            r#"{"passed":true,"score":1.1}"#,
            r#"{"passed":true,"score":-0.1}"#,
            r#"{"passed":"true","score":1}"#,
            r#"[true, 1, "success"]"#,
            r#"incomplete {"passed":true,"score":1}"#,
            r#"{"passed":false,"passed":true,"score":1}"#,
            r#"{"passed":true,"score":1,"declined":true}"#,
        ] {
            assert!(parse_correctness_grade(invalid).is_err(), "{invalid}");
        }
        assert!(parse_correctness_grade(r#"{"passed":true,"score":1}"#).is_ok());
        assert!(parse_correctness_grade(r#"{"passed":false,"score":0}"#).is_ok());
    }
}
