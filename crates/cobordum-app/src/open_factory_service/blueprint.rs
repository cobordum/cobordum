//! A scope owns its driver, routing decisions and ordered gates. Inline
//! and child prompts use the same path for accounting and pausing.
use super::*;

struct ScopeDriver {
    worker: String,
    agent: PublicId,
    taint: TaintLevel,
}

struct ActiveScope<'a> {
    scope: &'a CompiledScope,
    driver: ScopeDriver,
    name: String,
    restored: Option<ScopeFrame>,
}

struct Visit<'a> {
    stage: &'a CompiledStage,
    first_record: usize,
    entry: StageEntry,
}

impl<'a> ActiveScope<'a> {
    fn visit(&mut self, state: &FactoryExecState<'_>) -> DomainResult<Visit<'a>> {
        let stage = self.scope.stages.get(&self.name).ok_or_else(|| {
            DomainError::internal(format!("blueprint stage '{}' missing in scope", self.name))
        })?;
        // Consume a restored frame once. Returning along a loop edge
        // starts a new visit even if the stage name is identical.
        let (first_record, entry) = match self.restored.take() {
            Some(frame) => (frame.first_record, frame.entry(stage, state.frames.len())?),
            None => (state.stages.len(), StageEntry::Start),
        };
        Ok(Visit {
            stage,
            first_record,
            entry,
        })
    }
}

impl FactoryExecState<'_> {
    fn paused(&self) -> bool {
        self.pending_gate.is_some() || self.worker_wait.is_some()
    }

    // Both names refer to one decision. Retiring it must never make
    // a consumed launch answer available to a later visit.
    fn retire_decision(&mut self, stage: &str, gate: &str) -> String {
        let scoped_key = format!("{stage}:{gate}");
        self.recorded_gates.remove(&scoped_key);
        self.recorded_gates.remove(gate);
        scoped_key
    }
}

impl OpenFactoryService {
    async fn start_scope_agent(
        &self,
        state: &FactoryExecState<'_>,
        worker: &str,
        parent: Option<PublicId>,
        taint: TaintLevel,
    ) -> DomainResult<PublicId> {
        let prov = state
            .provisioned_workers
            .get(worker)
            .ok_or_else(|| DomainError::not_found(format!("scope worker '{worker}' not found")))?;
        let factory = &state.compiled.manifest.name;
        if let Some(parent_id) = parent {
            let child = self
                .agent_runtime
                .launch_child_agent(
                    state.ctx,
                    state.org_id,
                    state.project_id,
                    parent_id,
                    prov.config_id,
                    Some(prov.profile_id),
                    prov.agent_name(&format!("{factory}:scope:{worker}")),
                    Some(worker.to_owned()),
                    Some(state.effective_sandbox),
                    taint,
                )
                .await?;
            return Ok(child.id);
        }
        let root = self
            .agent_runtime
            .launch_factory_root(
                state.ctx,
                state.org_id,
                state.project_id,
                prov.launch(format!("{factory}:{worker}"), state.effective_sandbox),
                &state.provider_target,
            )
            .await?;
        self.agent_runtime
            .elevate_agent_taint_preserving_state(root.id, taint)
            .await?;
        Ok(root.id)
    }

    async fn execute_leaf(
        &self,
        state: &mut FactoryExecState<'_>,
        driver: &mut ScopeDriver,
        stage: &CompiledStage,
        prompt: &str,
        params: &BTreeMap<String, PromptParamValue>,
    ) -> DomainResult<()> {
        let worker = canonical_worker_key(state.compiled, &stage.worker);
        let inline = worker == driver.worker;
        // A child is always new. A restored scope can have routed several
        // children without its own worker ever receiving a turn.
        let first_turn = !inline
            || state
                .worker_turns
                .get(&driver.agent)
                .copied()
                .unwrap_or_default()
                == 0;
        let composed = compose_stage_prompt(stage, prompt, params, state, first_turn);
        if let Some(message) = self
            .enforce_worker_hooks(state, &worker, &[&composed, prompt])
            .await?
        {
            state.stages.push(StageExecutionRecord {
                stage: stage.name.clone(),
                worker,
                execution_mode: "hook_denied".to_owned(),
                agent_id: driver.agent,
                parent_agent_id: None,
                output: message,
                taint_level: driver.taint,
                invoked_tools: Vec::new(),
                input_tokens: 0,
                output_tokens: 0,
                latency_ms: 0,
            });
            return Ok(());
        }

        let agent_id = if inline {
            driver.agent
        } else {
            let prov = state.provisioned_workers.get(&worker).ok_or_else(|| {
                DomainError::not_found(format!("stage worker '{}' not found", stage.worker))
            })?;
            let child = self
                .agent_runtime
                .launch_child_agent(
                    state.ctx,
                    state.org_id,
                    state.project_id,
                    driver.agent,
                    prov.config_id,
                    Some(prov.profile_id),
                    prov.agent_name(&format!(
                        "{}:{}:{worker}",
                        state.compiled.manifest.name, stage.name
                    )),
                    Some(stage.name.clone()),
                    Some(state.effective_sandbox),
                    driver.taint,
                )
                .await?;
            child.id
        };
        let summary = self
            .execute_worker_turn(state, &worker, agent_id, composed, driver.taint)
            .await?;
        let refreshed = self.agent_runtime.get_agent_internal(agent_id).await?;
        driver.taint = driver.taint.join(refreshed.taint_level);
        if !inline {
            self.agent_runtime
                .elevate_agent_taint_preserving_state(driver.agent, driver.taint)
                .await?;
        }
        validate_turn_outcome(&summary, &stage.name)?;
        state.stages.push(StageExecutionRecord {
            stage: stage.name.clone(),
            worker,
            execution_mode: if inline { "inline" } else { "child_run" }.to_owned(),
            agent_id: refreshed.id,
            parent_agent_id: refreshed.parent_agent_id,
            output: summary.final_response,
            taint_level: driver.taint,
            invoked_tools: summary.invoked_tools,
            input_tokens: summary.total_input_tokens,
            output_tokens: summary.total_output_tokens,
            latency_ms: summary.latency_ms,
        });
        Ok(())
    }

    async fn enter_scope<'a>(
        &self,
        state: &mut FactoryExecState<'_>,
        scope: &'a CompiledScope,
        explicit_start_stage: Option<&str>,
        parent: Option<PublicId>,
        incoming_taint: TaintLevel,
    ) -> DomainResult<ActiveScope<'a>> {
        let worker = canonical_worker_key(state.compiled, &scope.worker);
        let restored = state.frames.pop();
        let (agent, taint) = match &restored {
            Some(frame) => (frame.agent_id, incoming_taint.join(frame.taint)),
            None => (
                self.start_scope_agent(state, &worker, parent, incoming_taint)
                    .await?,
                incoming_taint,
            ),
        };
        let name = if let Some(frame) = &restored {
            frame.stage.clone()
        } else if let Some(start) = explicit_start_stage {
            start.to_owned()
        } else {
            let initial_prompt = state.initial_prompt.clone();
            self.select_blueprint_edge(
                state,
                agent,
                &worker,
                &scope.start_to,
                &initial_prompt,
                "start",
            )
            .await?
        };
        Ok(ActiveScope {
            scope,
            driver: ScopeDriver {
                worker,
                agent,
                taint,
            },
            name,
            restored,
        })
    }

    /// Keep waiting scopes on the heap. Polling a recursive async executor
    /// otherwise holds one large native stack frame per enclosing stage.
    pub(super) async fn execute_scope(
        &self,
        state: &mut FactoryExecState<'_>,
        scope: &CompiledScope,
        explicit_start_stage: Option<&str>,
        incoming_taint: TaintLevel,
    ) -> Result<(), ExecutionFailure> {
        let mut current = self
            .enter_scope(state, scope, explicit_start_stage, None, incoming_taint)
            .await?;
        let mut parents: Vec<(ActiveScope<'_>, Visit<'_>)> = Vec::new();
        loop {
            let visit = if current.name == "end" || state.paused() {
                // Both completion and pause return to the parent after its body.
                // On pause we save frames from innermost to outermost and never
                // run a waiting parent's gates or charge its outgoing edge.
                let Some((mut parent, visit)) = parents.pop() else {
                    return Ok(());
                };
                parent.driver.taint = parent.driver.taint.join(current.driver.taint);
                self.agent_runtime
                    .elevate_agent_taint_preserving_state(parent.driver.agent, parent.driver.taint)
                    .await?;
                current = parent;
                visit
            } else {
                let visit = current.visit(state)?;
                let driver = &mut current.driver;
                if visit.entry.reuse_output() {
                    if visit.entry == StageEntry::WorkerCompleted {
                        self.agent_runtime
                            .elevate_agent_taint_preserving_state(driver.agent, driver.taint)
                            .await?;
                    }
                } else {
                    match &visit.stage.body {
                        CompiledStageBody::Leaf { prompt, params, .. } => {
                            self.execute_leaf(state, driver, visit.stage, prompt, params)
                                .await?;
                        }
                        CompiledStageBody::Scope(nested) => {
                            let child = self
                                .enter_scope(state, nested, None, Some(driver.agent), driver.taint)
                                .await?;
                            parents.push((current, visit));
                            current = child;
                            continue;
                        }
                    }
                }
                visit
            };
            let Visit {
                stage,
                first_record,
                entry,
            } = visit;
            let ScopeDriver {
                agent,
                taint,
                ref worker,
            } = current.driver;
            if state.paused() {
                state.frames.push(ScopeFrame::new(
                    &stage.name,
                    agent,
                    taint,
                    first_record,
                    None,
                ));
                continue;
            }
            if !matches!(entry, StageEntry::GateResolved { .. }) {
                state
                    .stage_spans
                    .entry(stage.name.clone())
                    .or_default()
                    .push(first_record..state.stages.len());
            }
            // A denied leaf produces no verdict. Never feed its diagnostic
            // to a model for routing or treat it as a gate answer.
            let denied = state.stages[first_record..]
                .iter()
                .any(StageExecutionRecord::denied);
            if denied {
                // Skipping evaluation must also retire the previous visit's
                // decisions, including those on an enclosing denied scope.
                for gate in &stage.gates {
                    state.retire_decision(&stage.name, &gate.name);
                }
            } else if let Some(index) =
                self.evaluate_stage_gates(state, agent, stage, entry.next_gate())?
            {
                state.frames.push(ScopeFrame::new(
                    &stage.name,
                    agent,
                    taint,
                    first_record,
                    Some(index),
                ));
                continue;
            }
            // Validate a denied route before charging the edge. Reaching
            // the limit must never hide an invalid skip past a human gate.
            let denied_exit = denied.then(|| denied_successor(stage)).transpose()?;
            state.transitions_taken = check_blueprint_transition_budget(
                state.transitions_taken,
                state.req.max_transitions,
            )
            .map_err(|error| match error.code {
                ErrorCode::ContractViolation => ExecutionFailure::TransitionLimit(error),
                _ => ExecutionFailure::Other(error),
            })?;
            current.name = if let Some(exit) = denied_exit {
                exit
            } else {
                let output = state
                    .stages
                    .last()
                    .ok_or_else(|| DomainError::internal("blueprint stage has no leaf result"))?
                    .output
                    .clone();
                self.select_blueprint_edge(state, agent, worker, &stage.to, &output, &stage.name)
                    .await?
            };
        }
    }

    fn evaluate_stage_gates(
        &self,
        state: &mut FactoryExecState<'_>,
        scope_agent_id: PublicId,
        stage: &CompiledStage,
        next_gate: usize,
    ) -> DomainResult<Option<usize>> {
        for (index, gate) in stage.gates.iter().enumerate().skip(next_gate) {
            // Only a known false predicate can skip a human gate.
            // Unrecognized prose always requires a human answer.
            let condition_holds = gate
                .when
                .as_deref()
                .map(|expr| evaluate_gate_predicate(expr, &state.recorded_gates))
                .transpose()?
                .flatten()
                .unwrap_or(true);
            // A supplied answer applies to one visit. A revised plan
            // needs fresh approval, even under the same stage name.
            let scoped_key = state.retire_decision(&stage.name, &gate.name);
            let supplied = state
                .req
                .gate_answers
                .get_key_value(&scoped_key)
                .or_else(|| state.req.gate_answers.get_key_value(&gate.name))
                .filter(|(key, _)| {
                    !state.consumed_gate_answers.contains(&scoped_key)
                        && !state.consumed_gate_answers.contains(*key)
                });

            let answer = match supplied {
                Some((key, answer)) if condition_holds && key == &gate.name => {
                    // A bare answer belongs to the first gate that opens.
                    // Different stages can declare different choices. Ask
                    // for a correction here instead of approving a later
                    // stage with an answer intended for this one.
                    state.consumed_gate_answers.insert(key.clone());
                    canonical_gate_answer(&gate.outputs, answer).ok()
                }
                Some((_, answer)) if condition_holds && !answer.trim().is_empty() => {
                    Some(canonical_gate_answer(&gate.outputs, answer)?)
                }
                _ => None,
            };
            match evaluate_blueprint_gate_pause(gate, condition_holds, answer) {
                GateEvaluationStatus::Skipped => {}
                GateEvaluationStatus::Satisfied => {
                    if let Some(answer) = answer {
                        state.record_answer(scoped_key, &gate.name, answer);
                    }
                }
                GateEvaluationStatus::PausedAwaitingHuman => {
                    let mut interaction = self.agent_runtime.build_gate_interaction(
                        state.project_id,
                        scope_agent_id,
                        &stage.name,
                        &gate.name,
                        &gate.prompt,
                        &gate.outputs,
                    )?;
                    interaction.destination =
                        Some(serde_json::json!({"open_factory_run_id": state.run_id}));
                    let pending = PendingHumanGate {
                        stage: stage.name.clone(),
                        gate: gate.name.clone(),
                        prompt: gate.prompt.clone(),
                        outputs: gate.outputs.clone(),
                        interaction_id: interaction.id,
                    };
                    // Persist the gate only together with the run and its
                    // complete stack, after every enclosing scope unwinds.
                    state.pending_gate = Some((pending, interaction));
                    return Ok(Some(index));
                }
            }
        }
        Ok(None)
    }

    async fn select_blueprint_edge(
        &self,
        state: &mut FactoryExecState<'_>,
        scope_agent_id: PublicId,
        canon_scope_worker: &str,
        edges: &[CompiledBlueprintEdge],
        stage_output: &str,
        stage_name: &str,
    ) -> DomainResult<String> {
        if edges.is_empty() {
            return Ok("end".to_owned());
        }
        if edges.len() == 1 && edges[0].when.is_none() {
            return Ok(edges[0].target_stage.clone());
        }

        // A satisfied gate edge has priority in declared order. Only
        // unconditional edges and prose remain eligible for the router.
        let mut eligible_edges = Vec::new();
        for edge in edges {
            match evaluate_gate_predicate(
                edge.when.as_deref().unwrap_or_default(),
                &state.recorded_gates,
            )? {
                Some(true) => return Ok(edge.target_stage.clone()),
                Some(false) => {}
                None => eligible_edges.push(edge),
            }
        }

        if eligible_edges.is_empty() {
            return Err(DomainError::contract_violation(format!(
                "stage '{stage_name}': no outgoing transition satisfied recorded gate values"
            )));
        }
        if eligible_edges.len() == 1 && eligible_edges[0].when.is_none() {
            return Ok(eligible_edges[0].target_stage.clone());
        }

        // 2. Explicit structured directive (`NEXT_STAGE: <target>`, last occurrence wins)
        if let Some(target) = next_stage_directive(stage_output, &eligible_edges)? {
            return Ok(target.to_owned());
        }

        // 3. Explicit `VERDICT: <token>` line (case-insensitive, LAST `VERDICT:` line wins so
        //    rubric prose earlier in the message never causes false branch matches!).
        let mut matches: Vec<&CompiledBlueprintEdge> = Vec::new();
        let verdict = last_verdict(stage_output);
        if let Some(lower_verdict) = &verdict {
            matches = eligible_edges
                .iter()
                .copied()
                .filter(|edge| {
                    edge.when.as_deref().is_some_and(|expr| {
                        deterministic_verdict_matches(expr, &edge.target_stage, lower_verdict)
                    })
                })
                .collect();
        }

        // 4. Deterministic keyword match in exact declared edge order. A verdict
        // that no condition names must not turn into a match on the prose
        // around it, such as "the tests pass" before "VERDICT: fail".
        if matches.is_empty() && verdict.is_none() {
            let lower_out = stage_output.to_ascii_lowercase();
            for edge in &eligible_edges {
                match edge.when.as_deref() {
                    None if matches.is_empty() => return Ok(edge.target_stage.clone()),
                    None => break,
                    Some(when_expr) => {
                        if deterministic_when_matches(when_expr, &edge.target_stage, &lower_out) {
                            matches.push(edge);
                        }
                    }
                }
            }
        }

        // 5. Ask the scope's worker to resolve an ambiguous choice. Words
        // cannot tell "approved" from "not approved". An invalid response
        // must never select an arbitrary outgoing branch.
        let candidates = if matches.is_empty() {
            eligible_edges
        } else {
            matches
        };
        if let Some(target) = only_target(&candidates) {
            return Ok(target.to_owned());
        }

        self.ask_worker_to_choose_edge(
            state,
            scope_agent_id,
            canon_scope_worker,
            &candidates,
            stage_output,
            stage_name,
        )
        .await
    }

    async fn ask_worker_to_choose_edge(
        &self,
        state: &mut FactoryExecState<'_>,
        scope_agent_id: PublicId,
        canon_scope_worker: &str,
        candidates: &[&CompiledBlueprintEdge],
        stage_output: &str,
        stage_name: &str,
    ) -> DomainResult<String> {
        let edge_list = candidates
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                format!(
                    "{idx}: target='{}' when='{}'",
                    e.target_stage,
                    e.when.as_deref().unwrap_or("unconditional")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");

        let content = format!(
            "Stage '{stage_name}' produced:\n{stage_output}\n\nCandidate outgoing edges (in priority order):\n{edge_list}\n\nReturn JSON with the chosen edge_index."
        );
        if let Some(reason) = self
            .enforce_worker_hooks(state, canon_scope_worker, &[&content])
            .await?
        {
            return Err(DomainError::contract_violation(reason));
        }
        let worker = state
            .provisioned_workers
            .get(canon_scope_worker)
            .ok_or_else(|| {
                DomainError::internal(format!(
                    "missing blueprint router worker '{canon_scope_worker}'"
                ))
            })?;
        let response = self.invoke_auxiliary(
            scope_agent_id, &state.provider_target.name, &worker.model_name,
            r#"You are a blueprint router. Choose the single matching transition edge. Respond ONLY with JSON: {"edge_index": <integer>}."#.to_owned(),
            content,
        ).await?;
        state.extra_input_tokens = state
            .extra_input_tokens
            .saturating_add(response.usage.input_tokens_total);
        state.extra_output_tokens = state
            .extra_output_tokens
            .saturating_add(response.usage.output_tokens_total);

        // An externally tagged variant requires a single named choice.
        // A struct of optional fields also accepts positional arrays.
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Decision {
            EdgeIndex(usize),
            TargetStage(String),
        }
        let chosen = match serde_json::from_str::<Decision>(&response.text) {
            Ok(Decision::EdgeIndex(index)) => candidates.get(index),
            Ok(Decision::TargetStage(target)) => {
                candidates.iter().find(|edge| edge.target_stage == target)
            }
            Err(_) => None,
        };
        chosen.map(|edge| edge.target_stage.clone()).ok_or_else(|| {
            DomainError::contract_violation(format!(
                "invalid blueprint router decision for '{stage_name}'"
            ))
        })
    }
}

/// Several edges to one stage leave nothing to choose.
fn only_target<'a>(edges: &[&'a CompiledBlueprintEdge]) -> Option<&'a str> {
    let (first, rest) = edges.split_first()?;
    rest.iter()
        .all(|edge| edge.target_stage == first.target_stage)
        .then_some(&first.target_stage)
}

#[cfg(test)]
mod routing_tests {
    use super::{
        CompiledBlueprintEdge, DomainResult, deterministic_verdict_matches, last_verdict,
        next_stage_directive,
    };

    #[test]
    fn directives_keep_the_full_stage_name_and_use_the_last_occurrence() -> DomainResult<()> {
        let choices = ["QA", "QA Review", "qafinal", "qa__final", "qa__final."].map(|name| {
            CompiledBlueprintEdge {
                target_stage: name.to_owned(),
                when: None,
                extensions: Default::default(),
            }
        });
        let edges = choices.each_ref();
        for (text, expected) in [
            ("NEXT_STAGE: QA Review", "QA Review"),
            ("NEXT_STAGE: QA NEXT_STAGE: QA Review", "QA Review"),
            ("NEXT_STAGE: QA\n**Next_Stage:** `qa review`.", "QA Review"),
            ("NEXT_STAGE: qa__final", "qa__final"),
            ("__NEXT_STAGE__: **qa__final**", "qa__final"),
            ("NEXT_STAGE: qa__final.", "qa__final."),
        ] {
            assert_eq!(
                next_stage_directive(text, &edges)?,
                Some(expected),
                "{text}"
            );
        }
        assert_eq!(next_stage_directive("NOT_NEXT_STAGE: QA", &edges)?, None);
        assert_eq!(
            next_stage_directive("NEXT_STAGE: QA Missing", &edges)?,
            None
        );
        Ok(())
    }

    #[test]
    fn case_variants_require_exact_spelling_unless_the_destination_is_unique() -> DomainResult<()> {
        let choices = ["QA", "qa"].map(|name| CompiledBlueprintEdge {
            target_stage: name.to_owned(),
            when: None,
            extensions: Default::default(),
        });
        let edges = choices.each_ref();
        assert_eq!(next_stage_directive("NEXT_STAGE: qa", &edges)?, Some("qa"));
        assert!(next_stage_directive("NEXT_STAGE: Qa", &edges).is_err());
        assert_eq!(
            next_stage_directive("NEXT_STAGE: Qa", &[edges[0], edges[0]])?,
            Some("QA")
        );
        Ok(())
    }

    #[test]
    fn verdicts_still_use_one_token_and_accept_emphasis() {
        assert_eq!(
            last_verdict("VERDICT: retry **VERDICT**: `pass`. Details."),
            Some("pass".to_owned())
        );
        assert_eq!(
            last_verdict("__VERDICT:__ **changes_requested**"),
            Some("changes_requested".to_owned())
        );
        assert_eq!(last_verdict("NONVERDICT: pass"), None);
        for (text, verdict) in [
            (
                "VERDICT: **Changes Requested** - see above",
                "changes_requested",
            ),
            ("VERDICT: needs-spec.", "needs_spec"),
            ("**VERDICT: pass**.", "pass"),
            ("Tests pass.\n**VERDICT: ** fail", "fail"),
            (
                "Only `VERDICT: pass` without blockers.\n\n**VERDICT:**\n\nchanges_requested",
                "changes_requested",
            ),
            ("## VERDICT:\nfail\n\nFixed.\nVERDICT: pass", "pass"),
            ("Tests pass.\n**VERDICT:**\n```\nfail\n```", "fail"),
            ("Tests pass.\n*VERDICT:*\nfail", "fail"),
            ("Tests pass.\n***VERDICT:***\nfail", "fail"),
            ("Tests pass.\n**VERDICT:**", ""),
            ("Tests pass.\n**Review Verdict:**\nfail", "fail"),
            ("Tests pass.\n### Final Verdict:\n\nFAIL", "fail"),
            ("Tests pass.\n__VERDICT:__\nfail", "fail"),
            (
                "VERDICT: changes_requested\n\nWhat would change this verdict:\nPass the ID.",
                "changes_requested",
            ),
            (
                "## Verdict:\npass\n\nReasons for this verdict:\n- Direct fix: ruled out",
                "pass",
            ),
            (
                "Security verdict: pass\n\n**Overall Verdict:**\n\nchanges_requested",
                "changes_requested",
            ),
            (
                "Previous verdict: changes_requested (fixed)\n**Final Verdict:**\n**Pass** - all green",
                "pass",
            ),
            (
                "**Final Verdict:**\nchanges_requested\n\nWhat would change this verdict:\nPass the ID.",
                "changes_requested",
            ),
            (
                "Final Verdict:\nOut of scope.\n\nReasons for this verdict:\n- Pass the ID.",
                "out_of_scope",
            ),
            ("Tests pass.\nMy verdict:\nThis needs more work.", ""),
            ("Tests pass.\n**VERDICT:**\n\n`fail`", "fail"),
            ("__VERDICT: pass__ - all tests green", "pass"),
            (
                "**VERDICT: changes_requested** - two blockers",
                "changes_requested",
            ),
            ("VERDICT: out of scope", "out_of_scope"),
            (
                "VERDICT: Changes requested earlier are resolved. PASS",
                "changes",
            ),
            (
                "VERDICT: changes_requested_minor",
                "changes_requested_minor",
            ),
        ] {
            assert_eq!(last_verdict(text).as_deref(), Some(verdict), "{text}");
        }
        assert!(!deterministic_verdict_matches("verdict is pass", "", ""));
    }

    /// Every form of a verdict must survive every explanation after it.
    #[test]
    fn explanations_never_replace_a_verdict() {
        let words = [
            ("pass", "pass"),
            ("Changes requested", "changes_requested"),
            ("needs_spec", "needs_spec"),
            ("fail", "fail"),
        ];
        let forms = [
            "VERDICT: {}",
            "**VERDICT: {}**",
            "**Verdict:** {} - see above",
            "Verdict:\n{}",
            "### Final Verdict:\n\n**{}**",
            "**Overall Verdict:**\n```\n{}\n```",
            "Security verdict: ok\n\nReview Verdict:\n{}.",
        ];
        let headings = [
            "Reasons for this verdict:",
            "**What would change this verdict:**",
            "### Evidence for the verdict:",
        ];
        let explanations = [
            "Pass the tenant ID to the query.",
            "- Pass the tenant ID.",
            "- Direct fix: ruled out",
            "- Direct fix \u{2014} ruled out",
            "- **Direct fix** - ruled out",
            "* Changes requested (two tests) are in place",
            "+ pass",
            "\u{2022} pass",
            "1. Tests cover every case\n2. No secrets",
            "2) pass",
            "All tests pass, nothing fails.",
            "Changes requested earlier are resolved.",
            "",
        ];
        for (word, verdict) in words {
            for form in forms {
                let answer = form.replace("{}", word);
                assert_eq!(last_verdict(&answer).as_deref(), Some(verdict), "{answer}");
                for heading in headings {
                    for explanation in explanations {
                        let text = format!("{answer}\n\n{heading}\n{explanation}");
                        assert_eq!(last_verdict(&text).as_deref(), Some(verdict), "{text}");
                    }
                }
            }
        }
    }
}
