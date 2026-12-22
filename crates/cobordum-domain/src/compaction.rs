use crate::error::{DomainError, DomainResult};
use crate::events::{AgentEvent, AgentEventPayload};
use crate::execution::AgentInputKind;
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

/// Return the opening user request for the current lease and its continuations.
/// Events belong to one agent and are ordered by increasing sequence. A steering
/// message or a response marker must not release the original tool results.
pub fn protected_opening_sequence(events: &[AgentEvent], opening_seq: i64) -> i64 {
    events
        .iter()
        .rev()
        .find(|ev| {
            ev.sequence <= opening_seq
                && ev.is_opening_event
                && matches!(
                    ev.payload,
                    AgentEventPayload::AgentInput {
                        input_kind: AgentInputKind::Content,
                        ..
                    }
                )
        })
        .map_or(opening_seq, |ev| ev.sequence)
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

impl AtomicGroup {
    fn split_after(self, seq: i64) -> bool {
        self.start_seq <= seq && seq < self.end_seq
    }
}

fn compaction_start(prior: i64, groups: &[AtomicGroup]) -> DomainResult<i64> {
    if prior < 0 || groups.iter().any(|g| g.start_seq > g.end_seq) {
        return Err(DomainError::validation(
            "invalid compaction watermark or reversed atomic group",
        ));
    }
    if groups.iter().any(|g| g.split_after(prior)) {
        return Err(DomainError::conflict(
            "prior compaction boundary splits an atomic tool group",
        ));
    }
    prior.checked_add(1).ok_or_else(|| {
        DomainError::conflict("no representable event sequence after compaction watermark")
    })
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
    let start = compaction_start(prior_summarized_through, atomic_groups)?;
    let total_tokens = events
        .iter()
        .filter(|e| e.sequence >= start)
        .try_fold(0_u64, |sum, e| sum.checked_add(e.estimated_tokens))
        .ok_or_else(|| DomainError::validation("compaction token total exceeds u64"))?;
    let target_summarize_tokens = total_tokens.saturating_sub(desired_retain_tokens);

    // Keep the first safe boundary closest to the target, including on ties.
    let mut best = None;
    let mut cumulative = 0u64;
    for ev in events {
        if ev.sequence < start {
            continue;
        }
        // This is a prefix of the same nonnegative, checked total.
        cumulative += ev.estimated_tokens;
        if !ev.is_safe_boundary {
            continue;
        }
        if opening_requires_verbatim && ev.sequence >= opening_event_sequence {
            continue;
        }
        if atomic_groups.iter().any(|g| g.split_after(ev.sequence)) {
            continue;
        }
        let distance = cumulative.abs_diff(target_summarize_tokens);
        if best.is_none_or(|(_, previous)| distance < previous) {
            best = Some((ev.sequence, distance));
        }
    }

    let (end, _) = best.ok_or_else(|| {
        DomainError::conflict(
            "no safe compaction boundary exists without violating verbatim opening or atomic groups",
        )
    })?;
    let plan = CompactionPlan {
        event_sequence_start: start,
        event_sequence_end: end,
    };
    validate_compaction_plan(
        prior_summarized_through,
        opening_event_sequence,
        opening_requires_verbatim,
        atomic_groups,
        &plan,
    )?;
    Ok(plan)
}

pub fn validate_compaction_plan(
    prior_summarized_through: i64,
    opening_event_sequence: i64,
    opening_requires_verbatim: bool,
    atomic_groups: &[AtomicGroup],
    plan: &CompactionPlan,
) -> DomainResult<()> {
    if plan.event_sequence_start != compaction_start(prior_summarized_through, atomic_groups)? {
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
        if g.split_after(plan.event_sequence_end) {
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

    fn event(sequence: i64, estimated_tokens: u64) -> CompactionCandidateEvent {
        CompactionCandidateEvent {
            sequence,
            estimated_tokens,
            is_safe_boundary: true,
        }
    }

    #[test]
    fn invalid_prior_or_overflow_never_produces_a_window() {
        let plan = CompactionPlan {
            event_sequence_start: 3,
            event_sequence_end: 4,
        };
        let groups = [AtomicGroup {
            start_seq: 2,
            end_seq: 4,
        }];
        // The end looks safe in isolation, but the prior boundary already
        // separates the tool call from its result.
        assert!(validate_compaction_plan(2, 0, false, &groups, &plan).is_err());
        assert!(plan_compaction(2, 0, false, &[event(4, 1)], &groups, 0).is_err());
        assert!(validate_compaction_plan(i64::MAX, 0, false, &[], &plan).is_err());
        assert!(plan_compaction(i64::MAX, 0, false, &[], &[], 0).is_err());
        let events = [event(1, u64::MAX), event(2, 1)];
        assert!(plan_compaction(0, 0, false, &events, &[], 0).is_err());
        // Tokens in a previously summarized prefix don't count towards overflow.
        assert!(plan_compaction(1, 0, false, &events, &[], 0).is_ok());
    }

    #[test]
    fn overlapping_groups_protect_the_whole_batch_and_ties_keep_the_first() {
        let events: Vec<_> = (1..=5).map(|seq| event(seq, 1)).collect();
        let groups = [
            AtomicGroup {
                start_seq: 2,
                end_seq: 4,
            },
            AtomicGroup {
                start_seq: 3,
                end_seq: 5,
            },
        ];
        // Prefixes of length 1 and 5 tie at distance 2, intermediate cuts split a group.
        let best = plan_compaction(0, 0, false, &events, &groups, 2);
        assert_eq!(best.map(|p| p.event_sequence_end).ok(), Some(1));
        let best = plan_compaction(0, 0, false, &events, &groups, 1);
        assert_eq!(best.map(|p| p.event_sequence_end).ok(), Some(5));
    }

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
