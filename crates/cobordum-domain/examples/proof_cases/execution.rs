//! Ground observations of execution.rs. Serialize the input fields separately
//! from the observed result so the probe does not reimplement any priorities.

use super::row;
use chrono::{DateTime, Duration, Utc};
use cobordum_domain::{
    execution::*,
    public_id::{IdKind, PublicId},
};
use uuid::Uuid;

fn reference(item: Option<&SequenceRefView>) -> String {
    item.map_or("NoRef".into(), |r| {
        format!(
            "(RefAt {} {})",
            r.event_sequence,
            !r.opening.input_ids.is_empty()
        )
    })
}

fn context(item: Option<&ContextView>) -> String {
    item.map_or("NoContext".into(), |c| {
        let recovery = match c.recovery {
            RecoveryKind::None => "NoRecovery",
            RecoveryKind::Retry => "Retry",
            RecoveryKind::Compact => "Compact",
            RecoveryKind::ReduceCompactionSource => "ReduceCompactionSource",
        };
        format!(
            "(ContextAt {} {} {:?} {recovery} {})",
            c.input_event_sequence,
            !c.opening.input_ids.is_empty(),
            c.state,
            c.retry_at.map_or(0, |time| time.timestamp())
        )
    })
}

fn heads(view: &ExecutionView) -> String {
    let batch = view.tool_batch.as_ref().map_or("NoBatch".into(), |batch| {
        let seq = batch.output_event_sequence;
        match &batch.completion {
            None => format!("(Incomplete {seq} {})", batch.has_runnable),
            Some(done) => format!(
                "(Finished {seq} {} {})",
                !batch.opening.input_ids.is_empty(),
                done.ready_at.timestamp()
            ),
        }
    });
    format!(
        "(Heads {} {batch} {})",
        view.stop_sequence,
        reference(view.output_limit.as_ref())
    )
}

fn projection(view: &ExecutionView) -> String {
    let turn = view.turn.as_ref().map_or("NoTurn".into(), |t| {
        format!(
            "(TurnAt {} {} {} {})",
            t.first_opening_sequence,
            t.first_content_sequence,
            t.latest_semantic_sequence,
            !t.opening.input_ids.is_empty()
        )
    });
    format!(
        "(ViewOf {} {} {} {} {turn} {} {} {} {} {} {})",
        view.state == AgentState::Archived,
        heads(view),
        view.max_normal_input_sequence,
        view.max_context_input_sequence,
        context(view.normal_context.as_ref()),
        context(view.compaction_context.as_ref()),
        reference(view.config_change.as_ref()),
        reference(view.checkpoint.as_ref()),
        view.inputs.steering,
        view.inputs.queued
    )
}

fn observation(result: SelectionResult) -> String {
    let work = match result.work {
        SelectedWork::None => "NoWork".into(),
        SelectedWork::Tool => "Tool".into(),
        SelectedWork::Input(admit) => format!("{admit:?}"),
        SelectedWork::Model {
            origin,
            kind,
            ready_at,
        } => {
            let origin = match origin {
                ModelOrigin::Retry => "RetryModel".into(),
                other => format!("{other:?}"),
            };
            format!("(Model {origin} {kind:?} {})", ready_at.timestamp())
        }
    };
    let wait = match result.wait {
        WaitKind::None => "NoWait",
        WaitKind::Idle => "WaitIdle",
        WaitKind::ToolBatch => "WaitBatch",
        WaitKind::ModelDeadline => "WaitDeadline",
        WaitKind::Archived => "WaitArchived",
    };
    let ready = result
        .logical_ready_at
        .map_or("NoTime".into(), |time| format!("(At {})", time.timestamp()));
    format!(
        "(Select {work} {wait} {} {} {ready})",
        result.incomplete_tools, result.turn_continuable
    )
}

fn compare(view: &ExecutionView, now: DateTime<Utc>) {
    let selected = select_next(view, now).unwrap_or_else(|e| panic!("invalid fixture {e}"));
    row(
        1,
        "selection",
        format!(
            "(let ((v {})) (and (exclusive (head v)) (= (select-next v {}) {})))",
            projection(view),
            now.timestamp(),
            observation(selected)
        ),
    );
}

pub(super) fn cases() {
    use ToolCallState::*;
    let states = [
        AwaitingAuthorization,
        AwaitingPermission,
        Ready,
        Running,
        Waiting,
        Completed,
    ];
    for state in states {
        for next in states {
            row(
                1,
                "tool_states",
                format!(
                    "(and (= (terminal Tc{state:?}) {}) (= (can-transition Tc{state:?} Tc{next:?}) {}))",
                    state.is_terminal(),
                    state.can_transition_to(next)
                ),
            );
        }
    }
    let now = DateTime::<Utc>::UNIX_EPOCH + Duration::seconds(10);
    for bits in 0..8 {
        let mut view = ExecutionView {
            state: if bits & 4 == 0 {
                AgentState::Active
            } else {
                AgentState::Archived
            },
            inputs: PendingInputsView {
                steering: bits & 2 != 0,
                queued: bits & 1 != 0,
            },
            stop_sequence: 0,
            max_normal_input_sequence: 5,
            max_context_input_sequence: 5,
            turn: None,
            normal_context: None,
            compaction_context: None,
            config_change: None,
            checkpoint: None,
            tool_batch: None,
            output_limit: None,
        };
        compare(&view, now);

        let opening = OpeningRef {
            input_ids: vec![Uuid::nil()],
            event_sequence: 4,
        };
        let empty = OpeningRef {
            input_ids: vec![],
            event_sequence: 4,
        };
        let started = ContextView {
            context_id: PublicId::new(IdKind::ModelCallContext),
            operation: OperationKind::Normal,
            state: ContextState::Started,
            recovery: RecoveryKind::None,
            retry_at: None,
            input_event_sequence: 5,
            source_event_sequence_end: 4,
            opening: opening.clone(),
        };
        let retry = |offset| ContextView {
            state: ContextState::Failed,
            recovery: RecoveryKind::Retry,
            retry_at: Some(now + Duration::seconds(offset)),
            ..started.clone()
        };
        let compact = |c: ContextView| ContextView {
            operation: OperationKind::Compaction,
            ..c
        };
        // Clock equality, semantic supersession, inactive compaction masking
        // a normal retry, and stale references on either side of the stop.
        for (first, latest, normal, compaction, refs) in [
            (4, 5, None, None, &opening),
            (6, 5, Some(retry(1)), None, &opening),
            (4, 5, Some(retry(-1)), None, &opening),
            (4, 5, Some(retry(0)), None, &opening),
            (4, 5, Some(retry(1)), None, &opening),
            (4, 6, Some(retry(1)), None, &opening),
            (4, 6, Some(started.clone()), None, &opening),
            (
                4,
                5,
                Some(retry(1)),
                Some(compact(ContextView {
                    state: ContextState::Succeeded,
                    ..started.clone()
                })),
                &opening,
            ),
            (
                4,
                5,
                Some(started.clone()),
                Some(compact(retry(1))),
                &opening,
            ),
            (
                6,
                5,
                Some(ContextView {
                    opening: empty.clone(),
                    ..retry(1)
                }),
                None,
                &empty,
            ),
        ] {
            view.turn = Some(TurnView {
                turn_id: PublicId::new(IdKind::AgentTurn),
                first_opening_sequence: first,
                first_content_sequence: first,
                latest_semantic_sequence: latest,
                opening: refs.clone(),
            });
            view.normal_context = normal;
            view.compaction_context = compaction;
            let at = |event_sequence| SequenceRefView {
                event_sequence,
                opening: refs.clone(),
            };
            for (cfg, checkpoint) in [(None, None), (Some(5), Some(7)), (Some(6), Some(7))] {
                view.config_change = cfg.map(at);
                view.checkpoint = checkpoint.map(at);
                let pending = ToolBatchView {
                    output_event_sequence: 6,
                    has_incomplete: true,
                    has_runnable: false,
                    batch_calls: 1,
                    batch_results: 0,
                    batch_events: 0,
                    completion: None,
                    opening: refs.clone(),
                };
                let done = |offset| ToolBatchView {
                    has_incomplete: false,
                    batch_results: 1,
                    batch_events: 1,
                    completion: Some(ToolBatchCompletionView {
                        last_result_sequence: 7,
                        ready_at: now + Duration::seconds(offset),
                    }),
                    ..pending.clone()
                };
                for (batch, output) in [
                    (None, None),
                    (None, Some(6)),
                    (Some(pending.clone()), None),
                    (
                        Some(ToolBatchView {
                            has_runnable: true,
                            ..pending.clone()
                        }),
                        None,
                    ),
                    (Some(done(-1)), None),
                    (Some(done(0)), None),
                    (Some(done(1)), None),
                ] {
                    view.tool_batch = batch;
                    view.output_limit = output.map(at);
                    for stop in [0, 5, 6, 7, 8] {
                        view.stop_sequence = stop;
                        compare(&view, now);
                    }
                    // This is the only invalid field combination in these views.
                    // Exercise both blocked/runnable and completed batches.
                    if bits == 0
                        && view.normal_context.is_none()
                        && cfg.is_none()
                        && view.tool_batch.is_some()
                    {
                        view.output_limit = Some(at(8));
                        row(
                            1,
                            "exclusive_heads",
                            format!(
                                "(= (exclusive {}) {})",
                                heads(&view),
                                validate_view(&view).is_ok()
                            ),
                        );
                    }
                }
            }
        }
    }
}
