use crate::error::{DomainError, DomainResult};
use serde::{Deserialize, Serialize};

pub const DEFAULT_IMAGE_TOKEN_ESTIMATE: u64 = 4_784;
pub const DEFAULT_BINARY_DOC_TOKEN_ESTIMATE: u64 = 8_192;
pub const MAX_RECENT_TAIL_TOKENS: u64 = 20_000;

/// Safety margin: `context_tokens / 20`, clamped to `[1024 (if ctx>=4096), 8192]`.
pub fn default_safety_margin_tokens(context_tokens: u64) -> u64 {
    let raw = context_tokens / 20;
    let min = if context_tokens >= 4_096 { 1_024 } else { 0 };
    raw.clamp(min, 8_192)
}

pub fn usable_input_tokens(context_tokens: u64, output_reserve_tokens: u64) -> u64 {
    let margin = default_safety_margin_tokens(context_tokens);
    context_tokens
        .saturating_sub(output_reserve_tokens)
        .saturating_sub(margin)
}

pub fn recent_tail_target_tokens(usable_input: u64) -> u64 {
    (usable_input / 4).min(MAX_RECENT_TAIL_TOKENS)
}

/// CJK-aware Cobordum token estimator: `(len(bytes) - cjkBytes + 3) / 4 + cjkRunes`.
pub fn estimate_text_tokens(text: &str) -> u64 {
    let mut cjk_bytes = 0usize;
    let mut cjk_runes = 0usize;
    for ch in text.chars() {
        if is_cjk(ch) {
            cjk_runes += 1;
            cjk_bytes += ch.len_utf8();
        }
    }
    let non_cjk = text.len().saturating_sub(cjk_bytes);
    (non_cjk.div_ceil(4) + cjk_runes) as u64
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3040..=0x309F // Hiragana
        | 0x30A0..=0x30FF // Katakana
        | 0x3400..=0x4DBF // CJK Ext A
        | 0x4E00..=0x9FFF // CJK Unified
        | 0xAC00..=0xD7AF // Hangul Syllables
        | 0xF900..=0xFAFF // CJK Compatibility
    )
}

/// Atomic event group (e.g., model_output with tool_calls + all matching tool_results).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicGroup {
    pub start_seq: i64,
    pub end_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionCandidateEvent {
    pub sequence: i64,
    pub estimated_tokens: u64,
    pub is_safe_boundary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionPlan {
    pub event_sequence_start: i64,
    pub event_sequence_end: i64,
}

/// Plans a safe, atomic-group-respecting, verbatim-opening-preserving context compaction window.
/// Matches `formal/proof_06_compaction.smt2` invariants.
pub fn plan_compaction(
    prior_summarized_through: i64,
    opening_event_sequence: i64,
    opening_requires_verbatim: bool,
    events: &[CompactionCandidateEvent],
    atomic_groups: &[AtomicGroup],
    desired_retain_tokens: u64,
) -> DomainResult<CompactionPlan> {
    let start = prior_summarized_through + 1;
    let total_tokens: u64 = events
        .iter()
        .filter(|e| e.sequence >= start)
        .map(|e| e.estimated_tokens)
        .sum();
    let target_summarize_tokens = total_tokens.saturating_sub(desired_retain_tokens);

    // Collect all valid safe end boundaries >= start that respect verbatim opening & atomic groups.
    let mut safe_ends = Vec::new();
    let mut cumulative = 0u64;
    for ev in events {
        if ev.sequence < start {
            continue;
        }
        cumulative += ev.estimated_tokens;
        if !ev.is_safe_boundary {
            continue;
        }
        if opening_requires_verbatim && ev.sequence >= opening_event_sequence {
            continue;
        }
        let splits_atomic = atomic_groups
            .iter()
            .any(|g| g.start_seq <= ev.sequence && ev.sequence < g.end_seq);
        if splits_atomic {
            continue;
        }
        safe_ends.push((ev.sequence, cumulative));
    }

    if safe_ends.is_empty() {
        return Err(DomainError::conflict(
            "no safe compaction boundary exists without violating verbatim opening or atomic groups",
        ));
    }

    // Pick safe end closest to target_summarize_tokens
    let best = safe_ends
        .into_iter()
        .min_by_key(|&(_, cum)| cum.abs_diff(target_summarize_tokens))
        .map(|(seq, _)| seq)
        .ok_or_else(|| DomainError::internal("missing compaction boundary"))?;

    validate_compaction_plan(
        prior_summarized_through,
        opening_event_sequence,
        opening_requires_verbatim,
        atomic_groups,
        &CompactionPlan {
            event_sequence_start: start,
            event_sequence_end: best,
        },
    )?;

    Ok(CompactionPlan {
        event_sequence_start: start,
        event_sequence_end: best,
    })
}

pub fn validate_compaction_plan(
    prior_summarized_through: i64,
    opening_event_sequence: i64,
    opening_requires_verbatim: bool,
    atomic_groups: &[AtomicGroup],
    plan: &CompactionPlan,
) -> DomainResult<()> {
    if plan.event_sequence_start != prior_summarized_through + 1 {
        return Err(DomainError::internal(
            "compaction start must equal prior_summarized_through + 1",
        ));
    }
    if plan.event_sequence_end < plan.event_sequence_start {
        return Err(DomainError::internal(
            "compaction end must be >= compaction start",
        ));
    }
    if opening_requires_verbatim && plan.event_sequence_end >= opening_event_sequence {
        return Err(DomainError::internal(
            "compaction cannot summarize verbatim opening event",
        ));
    }
    for g in atomic_groups {
        if g.start_seq <= plan.event_sequence_end && plan.event_sequence_end < g.end_seq {
            return Err(DomainError::internal(
                "compaction boundary cannot split an atomic tool group",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_verbatim_opening_and_atomic_groups() {
        let events = vec![
            CompactionCandidateEvent {
                sequence: 1,
                estimated_tokens: 100,
                is_safe_boundary: true,
            },
            CompactionCandidateEvent {
                sequence: 2,
                estimated_tokens: 200,
                is_safe_boundary: true,
            }, // tool_call
            CompactionCandidateEvent {
                sequence: 3,
                estimated_tokens: 200,
                is_safe_boundary: true,
            }, // tool_result
            CompactionCandidateEvent {
                sequence: 4,
                estimated_tokens: 100,
                is_safe_boundary: true,
            }, // opening
        ];
        let groups = vec![AtomicGroup {
            start_seq: 2,
            end_seq: 3,
        }];
        // Desire summarizing ~300 tokens -> seq 2 would split group (2..=3), so must pick seq 1 or 3 (not 2, not 4!)
        let plan = plan_compaction(0, 4, true, &events, &groups, 250).unwrap();
        assert_ne!(plan.event_sequence_end, 2);
        assert!(plan.event_sequence_end < 4);
    }
}
