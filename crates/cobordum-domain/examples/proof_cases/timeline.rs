use super::row;
use cobordum_domain::events::{EventWindow, MAX_AGENT_SEQUENCE};

pub(super) fn cases() {
    for tip in [
        i64::MIN,
        -1,
        0,
        1,
        2,
        MAX_AGENT_SEQUENCE - 1,
        MAX_AGENT_SEQUENCE,
        MAX_AGENT_SEQUENCE + 1,
        i64::MAX,
    ] {
        let answer = cobordum_domain::events::next_agent_sequence(tip);
        let accepted = answer.is_ok();
        let allocated = answer.unwrap_or(0);
        let value = if tip < 0 {
            format!("(- {})", tip.unsigned_abs())
        } else {
            tip.to_string()
        };
        row(
            14,
            "sequence",
            format!("(and (= (allocate {value}) {allocated}) (= (valid {allocated}) {accepted}))"),
        );
    }
    // All slices of 0..=3 rows over this alphabet. Every key may repeat.
    let alphabet = [0, 1, 3, 7, MAX_AGENT_SEQUENCE, MAX_AGENT_SEQUENCE + 1];
    let mut keys = vec![vec![]];
    for _ in 0..=3 {
        let mut next = Vec::new();
        for input in keys {
            for older in [false, true] {
                for cursor in [0, 2, 7, MAX_AGENT_SEQUENCE] {
                    for limit in [1, 2, 500] {
                        // Conflicting cursors exercise the precedence of before.
                        let after = if older { 5 } else { cursor };
                        let Ok(query) =
                            EventWindow::new(Some(after), older.then_some(cursor), Some(limit))
                        else {
                            // A rejected valid window must fail the independent row inventory.
                            continue;
                        };
                        let mut observed = [0; 3];
                        let reply = match query.finish(input.clone(), |key| *key) {
                            Err(_) => "Rejected".to_owned(),
                            Ok(page) => {
                                // Zero is the absent-cursor sentinel only in SMT.
                                assert_ne!(page.next_before_sequence, Some(0));
                                let len = page.data.len();
                                observed[..len].copy_from_slice(&page.data);
                                let [a, b, c] = observed;
                                format!(
                                    "(Page {len} {a} {b} {c} {} {} {})",
                                    page.next_after_sequence,
                                    page.next_before_sequence.unwrap_or(0),
                                    page.has_more
                                )
                            }
                        };
                        let mut padded = [0; 3];
                        padded[..input.len()].copy_from_slice(&input);
                        let [x, y, z] = padded;
                        row(
                            14,
                            "event_page",
                            format!(
                                "(and (= (slice {older} {cursor} {limit} {} {x} {y} {z}) {reply}) \
                                      (= {} {older}) (= {} {cursor}) (= {} (fetch (+ {limit} 2) {limit})))",
                                input.len(),
                                query.older(),
                                query.boundary(),
                                query.fetch_limit()
                            ),
                        );
                    }
                }
            }
            if input.len() < 3 {
                for key in alphabet {
                    let mut longer = input.clone();
                    longer.push(key);
                    next.push(longer);
                }
            }
        }
        keys = next;
    }
}
