//! Compare every supported stack depth and one invalid depth for both
//! kinds of body, including a gate on a completed nested scope.
use super::row;
use cobordum_domain::factory_checkpoint::StageEntry;

pub(super) fn cases() {
    for inner in 0..=9 {
        for leaf in [false, true] {
            for index in [
                None,
                Some(0),
                Some(1),
                Some(2),
                Some(3),
                Some(usize::MAX - 1),
                Some(usize::MAX),
            ] {
                let position = index.map_or(0, |i| i as u128 + 1);
                for count in [0, 1, 2, 4, usize::MAX] {
                    let actual = match StageEntry::from_frame(inner, leaf, index, count) {
                        None => "Invalid".to_owned(),
                        Some(entry) => {
                            let action = match entry {
                                StageEntry::Start => "Fresh",
                                StageEntry::ResumeChild => "Descend",
                                StageEntry::WorkerCompleted => "Worker",
                                StageEntry::GateResolved { .. } => "Gate",
                            };
                            format!(
                                "(Entry {action} {} {})",
                                entry.reuse_output(),
                                entry.next_gate()
                            )
                        }
                    };
                    row(
                        17,
                        "resume_entry",
                        format!("(= (position {inner} {leaf} {position} {count}) {actual})"),
                    );
                }
            }
        }
    }
}
