//! Enumerate all durable swarm status inputs and every pair in the fold.
use super::row;
use cobordum_domain::{
    events::ModelOutputStopReason as Stop, execution::AgentActivityState as Activity,
    swarm::SwarmRunOutcome as Outcome,
};

fn code(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Completed => 0,
        Outcome::Paused => 1,
        Outcome::Incomplete => 2,
    }
}

pub(super) fn cases() {
    for (activity_index, activity) in [
        Activity::Running,
        Activity::Idle,
        Activity::WaitingOnInteraction,
        Activity::Archived,
    ]
    .into_iter()
    .enumerate()
    {
        for started in [false, true] {
            for (stop_index, stop) in [
                None,
                Some(Stop::EndTurn),
                Some(Stop::ToolUse),
                Some(Stop::MaxTokens),
                Some(Stop::Refusal),
                Some(Stop::ContentFilter),
                Some(Stop::Error),
            ]
            .into_iter()
            .enumerate()
            {
                let actual = code(Outcome::classify(activity, started, stop));
                row(
                    13,
                    "swarm_outcome",
                    format!("(= (status {activity_index} {started} {stop_index}) {actual})"),
                );
            }
        }
    }
    let statuses = [Outcome::Completed, Outcome::Paused, Outcome::Incomplete];
    for left in statuses {
        for right in statuses {
            let actual = code(left.max(right));
            row(
                13,
                "swarm_fold",
                format!("(= (combine {} {}) {actual})", code(left), code(right)),
            );
        }
    }
}
