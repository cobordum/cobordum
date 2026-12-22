//! Exercise both the public boundary validator and the nearest-prefix planner.
use super::row;
use cobordum_domain::compaction::{
    AtomicGroup, CompactionCandidateEvent, CompactionPlan, plan_compaction,
    validate_compaction_plan,
};

fn integer(n: i64) -> String {
    if n < 0 {
        format!("(- {})", n.unsigned_abs())
    } else {
        n.to_string()
    }
}

fn interval(g: AtomicGroup) -> String {
    format!("(Interval {} {})", g.start_seq, g.end_seq)
}

fn group(start_seq: i64, end_seq: i64) -> AtomicGroup {
    AtomicGroup { start_seq, end_seq }
}

pub(super) fn cases() {
    for (prior, start) in [
        (-1, 0),
        (0, 0),
        (0, 1),
        (1, 1),
        (1, 2),
        (2, 3),
        (i64::MAX - 1, i64::MAX),
        (i64::MAX, i64::MIN),
    ] {
        for end in [0, 1, 2, 3, i64::MAX] {
            let plan = CompactionPlan {
                event_sequence_start: start,
                event_sequence_end: end,
            };
            for verbatim in [false, true] {
                for g in [group(1, 2), group(2, 3), group(3, 1), group(2, i64::MAX)] {
                    let ok = validate_compaction_plan(prior, 3, verbatim, &[g], &plan).is_ok();
                    row(
                        6,
                        "compaction_boundary",
                        format!(
                            "(= (valid (Window {} 3 {verbatim} {}) {} {end}) {ok})",
                            integer(prior),
                            interval(g),
                            integer(start)
                        ),
                    );
                }
            }
        }
    }

    // Two groups may have the same start, overlap, or include an open call.
    // The [0,0] sentinel in the model has no effect on a boundary.
    let groups = [
        vec![],
        vec![group(1, 2)],
        vec![group(2, 3)],
        vec![group(1, 2), group(1, 3)],
        vec![group(1, 2), group(2, 3)],
        vec![group(2, i64::MAX)],
    ];
    for actual in groups {
        let first = interval(actual.first().copied().unwrap_or(group(0, 0)));
        let other = interval(actual.get(1).copied().unwrap_or(group(0, 0)));
        for prior in [0, 1, 3] {
            for verbatim in [false, true] {
                for [a, b, c] in [[0, 0, 0], [1, 1, 1], [3, 1, 3], [u64::MAX, 0, 1]] {
                    for mask in 0..8 {
                        let event = |sequence, estimated_tokens| CompactionCandidateEvent {
                            sequence,
                            estimated_tokens,
                            is_safe_boundary: mask & (1 << (sequence - 1)) != 0,
                        };
                        let events = [event(1, a), event(2, b), event(3, c)];
                        for retain in [0, 2, u64::MAX] {
                            let plan =
                                plan_compaction(prior, 3, verbatim, &events, &actual, retain);
                            let result = plan.map_or("(- 1)".to_owned(), |plan| {
                                assert_eq!(plan.event_sequence_start, prior + 1);
                                plan.event_sequence_end.to_string()
                            });
                            row(
                                6,
                                "compaction_scan",
                                format!(
                                    "(= (plan-three (Window {prior} 3 {verbatim} {first}) {other} {a} {b} {c} {} {} {} {retain}) {result})",
                                    events[0].is_safe_boundary,
                                    events[1].is_safe_boundary,
                                    events[2].is_safe_boundary
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}
