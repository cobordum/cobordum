//! Worker prompt context uses completed stage records and checkpointed
//! spans. Only the first actual worker receives the unabridged input.
use super::*;

const STAGE_CONTEXT_CHARS: usize = 32_000;
const TASK_EXCERPT_CHARS: usize = 2_000;

fn stage_context(
    task: Option<&str>,
    stages: &[StageExecutionRecord],
    stage_spans: &BTreeMap<String, Vec<std::ops::Range<usize>>>,
    recorded_gates: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut parts = Vec::new();
    // A soft hook denial records a diagnostic without opening a worker
    // turn. It neither consumes the task nor supplies upstream output.
    let mut indices: Vec<_> = stages
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(i, stage)| (!stage.denied()).then_some(i))
        .take(4)
        .collect();
    indices.reverse();
    let input = task.map(str::trim).filter(|s| !s.is_empty());
    let Some(first) = indices.first_mut() else {
        if let Some(input) = input {
            parts.push(format!("[Task Input]\n{input}"));
        }
        return parts;
    };
    if let Some(input) = input {
        let excerpt: String = input.chars().take(TASK_EXCERPT_CHARS).collect();
        parts.push(format!("[Task Excerpt]\n{excerpt}"));
    }

    let latest = append_decisions(&mut parts, stages, stage_spans, recorded_gates);
    // Keep four output slots. If the latest decided leaf has fallen
    // outside that window, replace only the oldest slot.
    if let Some(leaf) = latest.filter(|&i| i < *first) {
        *first = leaf;
    }
    let mut outputs = String::from("[Upstream Stage Outputs]");
    let reserved = parts.iter().map(|p| p.chars().count() + 2).sum::<usize>() + outputs.len();
    let limit = ((STAGE_CONTEXT_CHARS - reserved) / indices.len()).min(8_000);
    for i in indices {
        let s = &stages[i];
        // Long workflow keys still have an exact record number. Never
        // let the label consume the space reserved for the actual output.
        let header = if s.stage.len() + s.worker.len() <= 512 {
            format!(
                "\n- [output #{}] stage '{}' ({}): ",
                i + 1,
                s.stage,
                s.worker
            )
        } else {
            format!("\n- [output #{}] (long labels omitted): ", i + 1)
        };
        outputs.extend(header.chars().chain(s.output.trim().chars()).take(limit));
    }
    parts.push(outputs);
    parts
}

/// Show complete decisions first, newest output first. Return the record
/// to retain even if the answer text itself is too long to display.
fn append_decisions(
    parts: &mut Vec<String>,
    stages: &[StageExecutionRecord],
    stage_spans: &BTreeMap<String, Vec<std::ops::Range<usize>>>,
    recorded_gates: &BTreeMap<String, String>,
) -> Option<usize> {
    let mut gates: Vec<_> = recorded_gates
        .iter()
        .filter_map(|(key, value)| {
            let (stage, _) = key.split_once(':')?;
            let leaf = decided_leaf(stages, stage_spans.get(stage)?)?;
            Some((leaf, key, value))
        })
        .collect();
    gates.sort_by_key(|(leaf, _, _)| std::cmp::Reverse(*leaf));
    let latest = gates.first().map(|(leaf, _, _)| *leaf);
    if !gates.is_empty() {
        let mut decisions = String::from("[Recorded Gate Answers]");
        let mut remaining = 4_000;
        let mut omitted = false;
        for (leaf, key, value) in gates {
            let label = format!("\n- [output #{}] {key} = ", leaf + 1);
            let length = label
                .chars()
                .chain(value.chars())
                .take(remaining + 1)
                .count();
            if length > remaining {
                // A long free-text answer must not hide a later short one
                // or be truncated into a different answer.
                omitted = true;
                continue;
            }
            decisions.push_str(&label);
            decisions.push_str(value);
            remaining -= length;
        }
        if omitted {
            decisions.push_str("\n[Additional gate text omitted]");
        }
        parts.push(decisions);
    }
    latest
}

pub(super) fn compose_stage_prompt(
    stage: &CompiledStage,
    stage_prompt: &str,
    stage_params: &BTreeMap<String, PromptParamValue>,
    state: &FactoryExecState<'_>,
    first_turn: bool,
) -> String {
    let mut parts = Vec::new();
    let title = stage.display_name.as_deref().unwrap_or(&stage.name);
    parts.push(format!("[Blueprint Stage: {} ({})]", stage.name, title));
    parts.extend(stage_context(
        first_turn.then_some(state.initial_prompt.as_str()),
        &state.stages,
        &state.stage_spans,
        &state.recorded_gates,
    ));
    if let Some(inputs) = &stage.inputs {
        parts.push(format!("[Expected Inputs]\n{}", inputs.trim()));
    }
    if !stage_prompt.trim().is_empty() {
        parts.push(format!("[Stage Instructions]\n{}", stage_prompt.trim()));
    }
    if let Some(params_block) = format_prompt_params(stage_params) {
        parts.push(format!("[Stage Parameters]\n{params_block}"));
    }
    if let Some(outputs) = &stage.outputs {
        parts.push(format!("[Expected Outputs]\n{}", outputs.trim()));
    }
    parts.join("\n\n")
}

#[cfg(test)]
mod stage_context_tests {
    use super::*;

    fn leaf(output: &str) -> StageExecutionRecord {
        StageExecutionRecord {
            stage: "plan".to_owned(),
            worker: "maker".to_owned(),
            execution_mode: "inline".to_owned(),
            agent_id: PublicId::new(IdKind::Agent),
            parent_agent_id: None,
            output: output.to_owned(),
            taint_level: TaintLevel::Untrusted,
            invoked_tools: Vec::new(),
            input_tokens: 0,
            output_tokens: 0,
            latency_ms: 0,
        }
    }

    #[test]
    fn decisions_follow_completed_visits_and_never_rebind_to_a_denial_or_pending_visit() {
        let mut stages = vec![
            leaf("draft"),
            leaf("decided"),
            leaf("blocked"),
            leaf("pending"),
        ];
        stages[2].execution_mode = "hook_denied".to_owned();
        let mut spans = BTreeMap::from([(
            "build".to_owned(),
            std::iter::once(0..2).collect::<Vec<_>>(),
        )]);
        let gates = BTreeMap::from([("build:release".to_owned(), "go".to_owned())]);
        let context = stage_context(None, &stages, &spans, &gates).join("\n\n");
        assert!(context.contains("[output #2] build:release = go"));
        assert!(context.contains("[output #2] stage 'plan' (maker): decided"));
        assert_eq!(context.matches("decided").count(), 1);
        assert!(!context.contains("blocked"));
        spans.entry("build".to_owned()).or_default().push(2..3);
        let denied = stage_context(None, &stages, &spans, &gates).join("\n\n");
        assert!(!denied.contains("build:release"));
        spans.entry("build".to_owned()).or_default().push(3..4);
        let revised = stage_context(None, &stages, &spans, &gates).join("\n\n");
        assert!(revised.contains("[output #4] build:release = go"));
        assert!(!revised.contains("[output #2] build:release"));
    }

    #[test]
    fn every_denial_mask_and_decided_output_through_eight_records() {
        let mut cases = 0;
        for n in 0..=8 {
            for mask in 0..(1 << n) {
                let mut stages = Vec::new();
                let mut eligible = Vec::new();
                for i in 0..n {
                    let mut record = leaf(&format!("item-{i}"));
                    record.stage = format!("visit-{i}");
                    if mask & (1 << i) == 0 {
                        eligible.push(i);
                    } else {
                        record.execution_mode = "hook_denied".into();
                    }
                    stages.push(record);
                }
                for decision in std::iter::once(None).chain(eligible.iter().copied().map(Some)) {
                    let mut spans = BTreeMap::new();
                    let mut gates = BTreeMap::new();
                    // Select mandatory outputs first. Fill any spare slots
                    // from newest to oldest, then restore chronological order.
                    let mut expected = BTreeSet::new();
                    if let Some(i) = decision {
                        gates.insert(format!("visit-{i}:approve"), "yes".into());
                        spans.insert(format!("visit-{i}"), std::iter::once(i..i + 1).collect());
                        expected.insert(i);
                    }
                    for &i in eligible.iter().rev() {
                        if expected.len() == 4 {
                            break;
                        }
                        expected.insert(i);
                    }
                    let text = stage_context(None, &stages, &spans, &gates).join("\n\n");
                    let actual: Vec<_> = text.lines().filter(|s| s.contains("item-")).collect();
                    let wanted: Vec<_> = expected
                        .into_iter()
                        .map(|i| {
                            format!("- [output #{}] stage 'visit-{i}' (maker): item-{i}", i + 1)
                        })
                        .collect();
                    assert_eq!(actual, wanted, "n={n} mask={mask} decision={decision:?}");
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 2304);
    }

    #[test]
    fn no_gate_block_means_four_outputs_can_share_the_full_remainder() {
        let large = "☀".repeat(8_000);
        let stages = vec![leaf(&large); 4];
        let context = stage_context(None, &stages, &BTreeMap::new(), &BTreeMap::new()).join("\n\n");
        assert_eq!(context.chars().count(), STAGE_CONTEXT_CHARS);
        assert_eq!(context.matches("stage 'plan'").count(), 4);
        assert!(!context.contains("Gate Answers"));
    }

    #[test]
    fn large_labels_cannot_hide_a_decided_output() {
        let mut plan = leaf("Decided result");
        plan.stage = "a".repeat(STAGE_CONTEXT_CHARS);
        let spans = BTreeMap::from([(plan.stage.clone(), std::iter::once(0..1).collect())]);
        let gates = BTreeMap::from([(format!("{}:approval", plan.stage), "yes".to_owned())]);
        let mut stages = vec![plan];
        stages.extend(vec![leaf("update"); 7]);
        let context = stage_context(None, &stages, &spans, &gates).join("\n\n");
        assert!(context.contains("[output #1] (long labels omitted): Decided result"));
        assert!(context.contains("[Additional gate text omitted]"));
        assert!(context.chars().count() <= STAGE_CONTEXT_CHARS);
    }

    #[test]
    fn stage_history_bounds_unicode_including_labels_task_decisions_and_outputs() {
        let large = "☀".repeat(STAGE_CONTEXT_CHARS + 1);
        let stages = vec![leaf(&large); 7];
        let spans = BTreeMap::from([("plan".to_owned(), vec![0..1, 1..2])]);
        let gates = BTreeMap::from([
            ("plan:approval".to_owned(), "approved".to_owned()),
            ("plan:additional".to_owned(), large.clone()),
        ]);
        let context = stage_context(Some(&large), &stages, &spans, &gates).join("\n\n");
        assert!(context.chars().count() <= STAGE_CONTEXT_CHARS);
        assert!(context.contains("[Additional gate text omitted]"));
        assert!(context.contains("[output #2] plan:approval = approved"));
        assert_eq!(context.matches("stage 'plan'").count(), 4);
        for i in [2, 5, 6, 7] {
            assert!(context.contains(&format!("[output #{i}] stage 'plan'")));
        }
    }
}
