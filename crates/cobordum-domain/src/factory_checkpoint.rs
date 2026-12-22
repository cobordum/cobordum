//! Durable blueprint run transitions. Each human gate has a fresh interaction
//! ID, even on a loop back to the same stage. The revision prevents ABA races.
use crate::events::{AgentEvent, AgentEventKind, AgentEventPayload, MAX_AGENT_SEQUENCE};
use crate::execution::{AgentInputKind, MAX_TURN_STEPS};
use crate::public_id::{IdKind, PublicId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// All persisted phases, including runs without a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactoryRunPhase {
    Running,
    PausedOnGate,
    PausedOnToolApproval,
    Completed,
    Failed,
}

impl FactoryRunPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::PausedOnGate => "paused_on_gate",
            Self::PausedOnToolApproval => "paused_on_tool_approval",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

impl std::str::FromStr for FactoryRunPhase {
    type Err = serde::de::value::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::deserialize(serde::de::value::StrDeserializer::new(value))
    }
}

/// A metadata projection for recovery. No prompts, outputs, claims,
/// credentials or continuation payloads belong in a run list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactoryRunSummary {
    pub run_id: PublicId,
    pub factory_name: Option<String>,
    pub status: FactoryRunPhase,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateChange {
    Unchanged,
    Open,
    Resolve,
    Cancel,
    /// The agent API already resolved the control. Consume the completed
    /// response chain without asking the tool to execute again.
    ResumeWorker,
}

/// One saved frame is consumed on each descent. An enclosing stage waiting
/// for a child must enter that child. A stage paused on its own gate has
/// already finished its entire body, even if the body is a nested scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageEntry {
    Start,
    ResumeChild,
    WorkerCompleted,
    GateResolved { next_gate: usize },
}

impl StageEntry {
    /// Validate the cursor before claiming the run and use the same
    /// classification when executing it. No saved frame can start a leaf.
    pub fn from_frame(
        inner_frames: usize,
        leaf: bool,
        gate_index: Option<usize>,
        gate_count: usize,
    ) -> Option<Self> {
        use crate::open_factory::MAX_BLUEPRINT_SCOPE_DEPTH;
        match (inner_frames, leaf, gate_index) {
            (0, _, Some(i)) if i < gate_count => Some(Self::GateResolved { next_gate: i + 1 }),
            (0, true, None) => Some(Self::WorkerCompleted),
            (1..=MAX_BLUEPRINT_SCOPE_DEPTH, false, None) => Some(Self::ResumeChild),
            _ => None,
        }
    }

    pub fn reuse_output(self) -> bool {
        matches!(self, Self::WorkerCompleted | Self::GateResolved { .. })
    }

    pub fn next_gate(self) -> usize {
        match self {
            Self::GateResolved { next_gate } => next_gate,
            _ => 0,
        }
    }
}

/// The loop's original pause identifies a particular turn, even when its
/// agent goes on to answer more questions or serve unrelated requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerWait {
    pub agent_id: PublicId,
    pub config_id: PublicId,
    pub control_id: PublicId,
    pub turn_id: PublicId,
    pub sequence: i64,
}

impl WorkerWait {
    pub fn valid(self) -> bool {
        self.agent_id.kind() == IdKind::Agent
            && self.config_id.kind() == IdKind::AgentConfig
            && matches!(
                self.control_id.kind(),
                IdKind::AgentInteraction | IdKind::ToolCall
            )
            && self.turn_id.kind() == IdKind::AgentTurn
            && (1..=MAX_AGENT_SEQUENCE).contains(&self.sequence)
    }

    /// Each continuation consumes at least one of the shared model steps.
    /// The bound also prevents corrupt high-water marks from creating an
    /// unbounded scan or overflowing during iteration.
    pub fn continuation_range(self, last: i64) -> Option<std::ops::RangeInclusive<i64>> {
        if !self.valid()
            || last <= self.sequence
            || last > MAX_AGENT_SEQUENCE
            || last - self.sequence >= MAX_TURN_STEPS as i64
        {
            return None;
        }
        Some(self.sequence + 1..=last)
    }

    /// Validate one entry in the ordered input history starting at this
    /// pause. The first turn has the original content. Each later turn must
    /// open with exactly the empty response named by its receipt. A steering
    /// message joins an existing turn without advancing its counter.
    pub fn matches_opening(
        self,
        sequence: i64,
        turn: PublicId,
        response: Option<PublicId>,
        event: &AgentEvent,
    ) -> bool {
        let AgentEventPayload::AgentInput {
            agent_input_id,
            input_kind,
            content_blocks,
            control_type: None,
            agent_config_id: None,
            ..
        } = &event.payload
        else {
            return false;
        };
        if !self.valid()
            || !event.is_opening_event
            || event.event_kind != AgentEventKind::AgentInput
            || event.agent_id != self.agent_id
            || event.turn_sequence != sequence
            || event.turn_id != turn
            || turn.kind() != IdKind::AgentTurn
            || agent_input_id.kind() != IdKind::AgentInput
        {
            return false;
        }
        match response {
            None => {
                sequence == self.sequence
                    && turn == self.turn_id
                    && *input_kind == AgentInputKind::Content
                    && !content_blocks.is_empty()
            }
            Some(id) => {
                self.continuation_range(sequence).is_some()
                    && turn != self.turn_id
                    && *agent_input_id == id
                    && *input_kind == AgentInputKind::InteractionResponse
                    && content_blocks.is_empty()
            }
        }
    }
}

/// Store revisions are monotone without wrap. The initial running checkpoint
/// must be new. A paused gate cannot advance independently of its interaction.
pub fn valid_run_transition(
    previous: Option<(&str, u64)>,
    next: (&str, u64),
    gate: GateChange,
) -> bool {
    let Some((from, revision)) = previous else {
        return next == ("running", 0) && gate == GateChange::Unchanged;
    };
    if revision.checked_add(1) != Some(next.1) {
        return false;
    }
    matches!(
        (from, next.0, gate),
        (
            "running",
            "completed" | "failed" | "paused_on_tool_approval",
            GateChange::Unchanged
        ) | ("running", "paused_on_gate", GateChange::Open)
            | ("paused_on_gate", "running", GateChange::Resolve)
            | (
                "paused_on_gate" | "paused_on_tool_approval",
                "failed",
                GateChange::Cancel
            )
            | (
                "paused_on_tool_approval",
                "running",
                GateChange::ResumeWorker
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revisions_cannot_wrap_or_reuse_a_gate() {
        assert!(valid_run_transition(
            None,
            ("running", 0),
            GateChange::Unchanged
        ));
        for rev in [0, 1, 2, u64::MAX - 1] {
            let from = Some(("paused_on_gate", rev));
            assert!(valid_run_transition(
                from,
                ("failed", rev + 1),
                GateChange::Cancel
            ));
            assert!(!valid_run_transition(
                from,
                ("running", rev + 1),
                GateChange::Cancel
            ));
            assert!(!valid_run_transition(
                Some(("running", rev)),
                ("running", rev + 1),
                GateChange::Unchanged
            ));
            assert!(valid_run_transition(
                from,
                ("running", rev + 1),
                GateChange::Resolve
            ));
            assert!(!valid_run_transition(
                from,
                ("running", rev),
                GateChange::Resolve
            ));
            assert!(!valid_run_transition(
                from,
                ("running", rev + 1),
                GateChange::Unchanged
            ));
        }
        assert!(!valid_run_transition(
            Some(("running", u64::MAX)),
            ("running", 0),
            GateChange::Unchanged
        ));
    }
}
