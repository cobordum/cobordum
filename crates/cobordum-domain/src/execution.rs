use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// Exact Cobordum execution policy constants
/// Includes model calls made after a human or custom-tool continuation.
pub const MAX_TURN_STEPS: usize = 8;
pub const MAX_PENDING_AGENT_CONTENT_INPUTS: usize = 50;
pub const MAX_SCHEDULED_AGENT_CONTENT_INPUTS: usize = 25;
pub const MAX_SELF_SCHEDULED_CRONS: usize = 32;
/// Live runtime cap, excluding the initial attempt.
pub const MAX_MODEL_CALL_RETRIES_PER_OPERATION: u32 = 2;
pub const CLAIM_FAILURE_DELAY_SECONDS: i64 = 60;
pub const DEFAULT_LEASE_DURATION_SECONDS: i64 = 90;
pub const MINIMUM_LEASE_DURATION_SECONDS: i64 = 15;
pub const MAXIMUM_LEASE_DURATION_SECONDS: i64 = 1800;

/// Client replay keys must fit the same representation on both transports.
pub fn validate_idempotency_key(key: &str) -> DomainResult<()> {
    if key.trim().is_empty()
        || key.len() > 255
        || !key.bytes().all(|b| b == b'\t' || (32..=126).contains(&b))
    {
        return Err(DomainError::validation("invalid Idempotency-Key"));
    }
    Ok(())
}

pub const INTERRUPTED_TOOL_MESSAGE: &str =
    "Tool call was interrupted; its external outcome is unknown.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Active,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentActivityState {
    Running,
    Idle,
    WaitingOnInteraction,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentInputState {
    Scheduled,
    Received,
    // Older runtimes stored the internal transition name.
    #[serde(alias = "consumed")]
    Resolved,
    Canceled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentInputKind {
    Content,
    Control,
    InteractionResponse,
    ConfigChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentInputDeliveryMode {
    Queued,
    Steering,
    Immediate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentControlType {
    CancelCurrent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextState {
    Started,
    Succeeded,
    Failed,
    Canceled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Normal,
    Compaction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryKind {
    None,
    Retry,
    Compact,
    ReduceCompactionSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallState {
    AwaitingAuthorization,
    AwaitingPermission,
    Ready,
    Running,
    Waiting,
    Completed,
}

impl ToolCallState {
    /// Canonical resource state matching the public snake_case representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingAuthorization => "awaiting_authorization",
            Self::AwaitingPermission => "awaiting_permission",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Completed => "completed",
        }
    }

    /// Strict terminal state check for crash-recovery non-reexecution invariant.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed)
    }

    /// Validates whether a tool call transition is permitted (completed is strictly absorbing).
    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (Self::Completed, _) => false,
            (
                Self::AwaitingAuthorization,
                Self::AwaitingPermission | Self::Ready | Self::Completed,
            ) => true,
            (Self::AwaitingPermission, Self::Ready | Self::Completed) => true,
            (Self::Ready, Self::Running | Self::Completed) => true,
            (Self::Running, Self::Waiting | Self::Completed) => true,
            (Self::Waiting, Self::Completed) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallOutcome {
    Succeeded,
    Failed,
    Denied,
    Canceled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallType {
    BuiltIn,
    Custom,
    Mcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallCaller {
    Model,
    Program,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelWorkKind {
    Start,
    Resume,
    Continue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelOrigin {
    Initial,
    Retry,
    Semantic,
    Config,
    Tools,
    OutputLimit,
    Checkpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputAdmissionKind {
    AdmitAllSteering,
    AdmitOneQueued,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitKind {
    None,
    Idle,
    ToolBatch,
    ModelDeadline,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpeningRef {
    pub input_ids: Vec<Uuid>,
    pub event_sequence: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnView {
    pub turn_id: PublicId,
    pub first_opening_sequence: i64,
    pub first_content_sequence: i64,
    pub latest_semantic_sequence: i64,
    pub opening: OpeningRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextView {
    pub context_id: PublicId,
    pub operation: OperationKind,
    pub state: ContextState,
    pub recovery: RecoveryKind,
    pub retry_at: Option<DateTime<Utc>>,
    pub input_event_sequence: i64,
    pub source_event_sequence_end: i64,
    pub opening: OpeningRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolBatchCompletionView {
    pub last_result_sequence: i64,
    pub ready_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolBatchView {
    pub output_event_sequence: i64,
    pub has_incomplete: bool,
    pub has_runnable: bool,
    pub batch_calls: usize,
    pub batch_results: usize,
    pub batch_events: usize,
    pub completion: Option<ToolBatchCompletionView>,
    pub opening: OpeningRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceRefView {
    pub event_sequence: i64,
    pub opening: OpeningRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingInputsView {
    pub steering: bool,
    pub queued: bool,
}

/// Complete durable execution head view fed to `select_next`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionView {
    pub state: AgentState,
    pub stop_sequence: i64,
    pub max_normal_input_sequence: i64,
    pub max_context_input_sequence: i64,
    pub turn: Option<TurnView>,
    pub normal_context: Option<ContextView>,
    pub compaction_context: Option<ContextView>,
    pub tool_batch: Option<ToolBatchView>,
    pub output_limit: Option<SequenceRefView>,
    pub config_change: Option<SequenceRefView>,
    pub checkpoint: Option<SequenceRefView>,
    pub inputs: PendingInputsView,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectedWork {
    None,
    Tool,
    Input(InputAdmissionKind),
    Model {
        origin: ModelOrigin,
        kind: ModelWorkKind,
        ready_at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionResult {
    pub work: SelectedWork,
    pub wait: WaitKind,
    pub incomplete_tools: bool,
    pub turn_continuable: bool,
    pub logical_ready_at: Option<DateTime<Utc>>,
}

/// Validates every structural invariant on `ExecutionView`.
pub fn validate_view(view: &ExecutionView) -> DomainResult<()> {
    if view.stop_sequence < 0
        || view.max_normal_input_sequence < 0
        || view.max_context_input_sequence < view.max_normal_input_sequence
    {
        return Err(DomainError::internal(
            "invalid execution sequence watermarks",
        ));
    }
    if view.turn.is_none()
        && (view.normal_context.is_some()
            || view.compaction_context.is_some()
            || view.tool_batch.is_some()
            || view.output_limit.is_some()
            || view.config_change.is_some()
            || view.checkpoint.is_some())
    {
        return Err(DomainError::internal(
            "execution head pointers must be nil when turn is nil",
        ));
    }
    if view.tool_batch.is_some() && view.output_limit.is_some() {
        return Err(DomainError::internal(
            "tool_batch and output_limit are mutually exclusive",
        ));
    }
    if let Some(nc) = &view.normal_context {
        if nc.operation != OperationKind::Normal
            || nc.input_event_sequence != view.max_normal_input_sequence
        {
            return Err(DomainError::internal(
                "normal_context operation/sequence invariant violated",
            ));
        }
        validate_context(nc)?;
    }
    if let Some(cc) = &view.compaction_context {
        let Some(nc) = &view.normal_context else {
            return Err(DomainError::internal(
                "compaction_context requires active normal_context",
            ));
        };
        if cc.operation != OperationKind::Compaction
            || cc.input_event_sequence != nc.input_event_sequence
            || cc.source_event_sequence_end <= 0
            || cc.source_event_sequence_end > cc.input_event_sequence
        {
            return Err(DomainError::internal(
                "compaction_context sequence bounds violated",
            ));
        }
        validate_context(cc)?;
    }
    if let Some(tb) = &view.tool_batch {
        if tb.has_runnable && !tb.has_incomplete {
            return Err(DomainError::internal(
                "tool_batch has_runnable implies has_incomplete",
            ));
        }
        if tb.has_incomplete != tb.completion.is_none() {
            return Err(DomainError::internal(
                "tool_batch has_incomplete must match completion.is_none()",
            ));
        }
        if let Some(comp) = &tb.completion
            && (tb.batch_calls == 0
                || tb.batch_calls != tb.batch_results
                || tb.batch_calls != tb.batch_events
                || comp.last_result_sequence <= tb.output_event_sequence)
        {
            return Err(DomainError::internal(
                "completed tool_batch counts or sequence invariant violated",
            ));
        }
    }
    Ok(())
}

fn validate_context(ctx: &ContextView) -> DomainResult<()> {
    if ctx.recovery != RecoveryKind::None && ctx.state != ContextState::Failed {
        return Err(DomainError::internal(
            "recovery_kind requires failed context state",
        ));
    }
    if (ctx.recovery == RecoveryKind::Retry) != ctx.retry_at.is_some() {
        return Err(DomainError::internal(
            "retry_at must be set iff recovery_kind == retry",
        ));
    }
    if ctx.recovery == RecoveryKind::Compact && ctx.operation != OperationKind::Normal {
        return Err(DomainError::internal(
            "compact recovery only valid on normal context",
        ));
    }
    if ctx.recovery == RecoveryKind::ReduceCompactionSource
        && ctx.operation != OperationKind::Compaction
    {
        return Err(DomainError::internal(
            "reduce_compaction_source only valid on compaction context",
        ));
    }
    Ok(())
}

/// Deterministic Cobordum `SelectNext(view, now)` priority state machine.
pub fn select_next(view: &ExecutionView, now: DateTime<Utc>) -> DomainResult<SelectionResult> {
    validate_view(view)?;

    // 1. Archived
    if view.state == AgentState::Archived {
        return Ok(SelectionResult {
            work: SelectedWork::None,
            wait: WaitKind::Archived,
            incomplete_tools: false,
            turn_continuable: false,
            logical_ready_at: None,
        });
    }

    // 2. Incomplete Tool Batch (highest runtime priority)
    if let Some(batch) = &view.tool_batch
        && view.stop_sequence <= batch.output_event_sequence
        && batch.has_incomplete
    {
        return if batch.has_runnable {
            Ok(SelectionResult {
                work: SelectedWork::Tool,
                wait: WaitKind::None,
                incomplete_tools: true,
                turn_continuable: true,
                logical_ready_at: Some(now),
            })
        } else {
            Ok(SelectionResult {
                work: SelectedWork::None,
                wait: WaitKind::ToolBatch,
                incomplete_tools: true,
                turn_continuable: true,
                logical_ready_at: None,
            })
        };
    }

    // 3. Steering Input Admission (preempts model call after tool batch settles)
    if view.inputs.steering {
        return Ok(SelectionResult {
            work: SelectedWork::Input(InputAdmissionKind::AdmitAllSteering),
            wait: WaitKind::None,
            incomplete_tools: false,
            turn_continuable: false,
            logical_ready_at: Some(now),
        });
    }

    // 4. Model Work Candidate Selection (strict priority 1..7)
    if let Some((origin, kind, ready_at)) = select_model_candidate(view, now) {
        return if ready_at > now {
            Ok(SelectionResult {
                work: SelectedWork::None,
                wait: WaitKind::ModelDeadline,
                incomplete_tools: false,
                turn_continuable: true,
                logical_ready_at: Some(ready_at),
            })
        } else {
            Ok(SelectionResult {
                work: SelectedWork::Model {
                    origin,
                    kind,
                    ready_at,
                },
                wait: WaitKind::None,
                incomplete_tools: false,
                turn_continuable: true,
                logical_ready_at: Some(ready_at),
            })
        };
    }

    // 5. Queued Input Admission
    if view.inputs.queued {
        return Ok(SelectionResult {
            work: SelectedWork::Input(InputAdmissionKind::AdmitOneQueued),
            wait: WaitKind::None,
            incomplete_tools: false,
            turn_continuable: false,
            logical_ready_at: Some(now),
        });
    }

    // 6. Idle
    Ok(SelectionResult {
        work: SelectedWork::None,
        wait: WaitKind::Idle,
        incomplete_tools: false,
        turn_continuable: false,
        logical_ready_at: None,
    })
}

fn select_model_candidate(
    view: &ExecutionView,
    now: DateTime<Utc>,
) -> Option<(ModelOrigin, ModelWorkKind, DateTime<Utc>)> {
    let turn = view.turn.as_ref()?;

    let governing = view
        .compaction_context
        .as_ref()
        .or(view.normal_context.as_ref())
        .filter(|ctx| {
            view.stop_sequence <= ctx.input_event_sequence
                && (ctx.state == ContextState::Started
                    || (ctx.state == ContextState::Failed && ctx.recovery != RecoveryKind::None))
        });

    // Candidate 1: Initial
    if view.max_context_input_sequence < turn.first_opening_sequence
        && view.stop_sequence <= turn.first_opening_sequence
        && !turn.opening.input_ids.is_empty()
    {
        return Some((ModelOrigin::Initial, ModelWorkKind::Start, now));
    }

    // Candidate 2: Retry
    if let Some(gov) = governing
        && turn.latest_semantic_sequence <= gov.input_event_sequence
        && gov.state == ContextState::Failed
        && gov.recovery == RecoveryKind::Retry
        && !gov.opening.input_ids.is_empty()
        && let Some(retry_at) = gov.retry_at
    {
        return Some((ModelOrigin::Retry, ModelWorkKind::Resume, retry_at));
    }

    // Candidate 3: Semantic supersession
    if let Some(gov) = governing
        && turn.latest_semantic_sequence > gov.input_event_sequence
        && !gov.opening.input_ids.is_empty()
    {
        return Some((ModelOrigin::Semantic, ModelWorkKind::Start, now));
    }

    // Candidate 4: Live config change
    if let Some(cfg) = &view.config_change
        && cfg.event_sequence > view.max_normal_input_sequence
        && view.stop_sequence <= cfg.event_sequence
        && turn.first_content_sequence > 0
        && cfg.event_sequence >= turn.first_content_sequence
        && !cfg.opening.input_ids.is_empty()
    {
        return Some((ModelOrigin::Config, ModelWorkKind::Start, now));
    }

    // Candidate 5: Completed tool batch
    if let Some(batch) = &view.tool_batch
        && view.stop_sequence <= batch.output_event_sequence
        && let Some(comp) = &batch.completion
        && !batch.opening.input_ids.is_empty()
    {
        return Some((ModelOrigin::Tools, ModelWorkKind::Continue, comp.ready_at));
    }

    // Candidate 6: Output limit continuation (max_tokens)
    if let Some(out) = &view.output_limit
        && view.stop_sequence <= out.event_sequence
        && out.event_sequence > view.max_normal_input_sequence
        && !out.opening.input_ids.is_empty()
    {
        return Some((ModelOrigin::OutputLimit, ModelWorkKind::Continue, now));
    }

    // Candidate 7: Compaction checkpoint ready
    if let Some(cp) = &view.checkpoint
        && cp.event_sequence > view.max_normal_input_sequence
        && view.stop_sequence <= cp.event_sequence
        && !cp.opening.input_ids.is_empty()
    {
        return Some((ModelOrigin::Checkpoint, ModelWorkKind::Start, now));
    }

    None
}

/// Deterministic Cobordum retry backoff: `1s * 2^(attempt-1)` capped at `30s`,
/// with FNV-1a 32-bit jitter in `[80%, 120%]`, capped at `30s`, honoring provider `retry_after`.
pub fn model_retry_backoff(
    context_id: &str,
    attempt_number: u32,
    provider_retry_after: Option<Duration>,
) -> Duration {
    let shift = attempt_number.saturating_sub(1).min(5);
    let base_ms: u64 = (1000u64 << shift).min(30_000);
    let key = format!("{context_id}:{attempt_number}");
    let hash = fnv1a_32(key.as_bytes());
    let pct = 80 + u64::from(hash % 41);
    let jittered_ms = ((base_ms * pct) / 100).min(30_000);
    let computed = Duration::milliseconds(jittered_ms as i64);
    match provider_retry_after {
        Some(ra) if ra > computed => ra,
        _ => computed,
    }
}

/// Keep long provider backoffs outside the synchronous execution loop.
/// Returning None preserves the original error (including its Retry-After)
/// for the caller. A shorter local timer must never override the provider.
pub fn model_retry_delay(context_id: &str, attempt: u32, error: &DomainError) -> Option<Duration> {
    if !error.transient || !(1..=MAX_MODEL_CALL_RETRIES_PER_OPERATION).contains(&attempt) {
        return None;
    }
    let retry_after = error.retry_after_seconds.unwrap_or_default();
    if retry_after > 30 {
        return None;
    }
    Some(model_retry_backoff(
        context_id,
        attempt,
        Some(Duration::seconds(retry_after as i64)),
    ))
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_id::IdKind;
    use proptest::prelude::*;

    fn empty_active_view() -> ExecutionView {
        ExecutionView {
            state: AgentState::Active,
            stop_sequence: 0,
            max_normal_input_sequence: 0,
            max_context_input_sequence: 0,
            turn: None,
            normal_context: None,
            compaction_context: None,
            tool_batch: None,
            output_limit: None,
            config_change: None,
            checkpoint: None,
            inputs: PendingInputsView::default(),
        }
    }

    #[test]
    fn incomplete_tool_batch_dominates_steering_and_model() {
        let now = Utc::now();
        let mut view = empty_active_view();
        let turn_id = PublicId::new(IdKind::AgentTurn);
        let opening = OpeningRef {
            input_ids: vec![Uuid::now_v7()],
            event_sequence: 1,
        };
        view.turn = Some(TurnView {
            turn_id,
            first_opening_sequence: 1,
            first_content_sequence: 1,
            latest_semantic_sequence: 2,
            opening: opening.clone(),
        });
        view.tool_batch = Some(ToolBatchView {
            output_event_sequence: 2,
            has_incomplete: true,
            has_runnable: true,
            batch_calls: 1,
            batch_results: 0,
            batch_events: 0,
            completion: None,
            opening,
        });
        view.inputs.steering = true;

        let sel = select_next(&view, now).unwrap();
        assert_eq!(sel.work, SelectedWork::Tool);
        assert!(sel.incomplete_tools);

        // Once canceled (stop_sequence > batch seq), steering wins!
        view.stop_sequence = 3;
        let sel2 = select_next(&view, now).unwrap();
        assert_eq!(
            sel2.work,
            SelectedWork::Input(InputAdmissionKind::AdmitAllSteering)
        );
    }

    #[test]
    fn completed_tool_call_never_transitions_back() {
        for target in [
            ToolCallState::AwaitingAuthorization,
            ToolCallState::AwaitingPermission,
            ToolCallState::Ready,
            ToolCallState::Running,
            ToolCallState::Waiting,
            ToolCallState::Completed,
        ] {
            assert!(!ToolCallState::Completed.can_transition_to(target));
            assert_eq!(serde_json::to_value(target).unwrap(), target.as_str());
        }
    }

    proptest! {
        #[test]
        fn prop_select_next_is_deterministic(
            archived in any::<bool>(),
            steering in any::<bool>(),
            queued in any::<bool>(),
            stop_seq in 0i64..10
        ) {
            let now = Utc::now();
            let view = ExecutionView {
                state: if archived { AgentState::Archived } else { AgentState::Active },
                stop_sequence: stop_seq,
                inputs: PendingInputsView { steering, queued },
                ..empty_active_view()
            };
            let a = select_next(&view, now).unwrap();
            let b = select_next(&view, now).unwrap();
            prop_assert_eq!(a, b);
        }
    }
}

#[cfg(test)]
mod retry_contract_tests {
    use super::*;
    #[test]
    fn provider_delay_is_respected_without_unbounded_sleep() {
        for attempt in 1..=MAX_MODEL_CALL_RETRIES_PER_OPERATION {
            for seconds in 0..=30 {
                let err = DomainError::rate_limited("throttled", seconds);
                let wait = model_retry_delay("context", attempt, &err).unwrap();
                assert!(
                    (Duration::seconds(seconds as i64)..=Duration::seconds(30)).contains(&wait)
                );
                assert!(wait >= model_retry_backoff("context", attempt, None));
            }
        }
        let denied = DomainError::rate_limited("slow", 31);
        assert!(model_retry_delay("context", 1, &denied).is_none());
        let err = DomainError::new(
            crate::error::ErrorCode::UpstreamUnavailable,
            "truncated stream",
        );
        assert!(model_retry_delay("context", 1, &err).is_none());
        let max = DomainError::rate_limited("invalid", u64::MAX);
        assert!(model_retry_delay("context", 1, &max).is_none());
        assert!(model_retry_delay("context", 3, &DomainError::rate_limited("stop", 1)).is_none());
    }
}
