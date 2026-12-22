//! Sequence windows are exclusive. Storage reads one extra record in the
//! requested direction. Event pages are always returned chronologically.
use super::*;

pub use crate::MAX_EXACT_SEQUENCE as MAX_AGENT_SEQUENCE;

/// The same positive, exactly representable JSON integer range applies to
/// event and turn numbers. A zero tip represents an empty log.
pub fn next_agent_sequence(tip: i64) -> DomainResult<i64> {
    if !(0..MAX_AGENT_SEQUENCE).contains(&tip) {
        return Err(DomainError::conflict("agent sequence exhausted or invalid"));
    }
    Ok(tip + 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventWindow {
    before: bool,
    boundary: i64,
    limit: usize,
}

impl EventWindow {
    pub fn new(
        after: Option<i64>,
        before: Option<i64>,
        limit: Option<usize>,
    ) -> DomainResult<Self> {
        let limit = limit.unwrap_or(100);
        for cursor in [after, before].into_iter().flatten() {
            if !(0..=MAX_AGENT_SEQUENCE).contains(&cursor) {
                return Err(DomainError::validation(
                    "event cursor is outside the supported range",
                ));
            }
        }
        if !(1..=500).contains(&limit) {
            return Err(DomainError::validation("event limit must be in 1..=500"));
        }
        Ok(Self {
            before: before.is_some(),
            boundary: before.or(after).unwrap_or(0),
            limit,
        })
    }
    pub fn older(self) -> bool {
        self.before
    }
    pub fn boundary(self) -> i64 {
        self.boundary
    }
    pub fn fetch_limit(self) -> i64 {
        self.limit as i64 + 1
    }

    /// Check ordering, including the lookahead row, before issuing cursors.
    /// Both event and turn storage return rows in the traversal direction.
    fn trim<T>(self, rows: &mut Vec<T>, sequence: impl Fn(&T) -> i64) -> DomainResult<bool> {
        if rows.len() > self.limit + 1 {
            return Err(DomainError::internal("page exceeds its fetch limit"));
        }
        let mut last = self.boundary;
        for row in rows.iter() {
            let seq = sequence(row);
            if !(1..=MAX_AGENT_SEQUENCE).contains(&seq)
                || if self.before {
                    last != 0 && seq >= last
                } else {
                    seq <= last
                }
            {
                return Err(DomainError::internal("unordered event page"));
            }
            last = seq;
        }
        let has_more = rows.len() > self.limit;
        rows.truncate(self.limit);
        Ok(has_more)
    }

    pub fn finish<T>(
        self,
        mut rows: Vec<T>,
        sequence: impl Fn(&T) -> i64,
    ) -> DomainResult<EventPage<T>> {
        let has_more = self.trim(&mut rows, &sequence)?;
        if self.before {
            rows.reverse();
        }
        let next_before_sequence = if self.before && has_more {
            rows.first().map(&sequence)
        } else {
            None
        };
        let next_after_sequence = rows.last().map_or(self.boundary, sequence);
        Ok(EventPage {
            data: rows,
            next_before_sequence,
            next_after_sequence,
            has_more,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventPage<T = AgentEvent> {
    pub data: Vec<T>,
    pub next_before_sequence: Option<i64>,
    pub next_after_sequence: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentTurn {
    pub id: PublicId,
    pub agent_id: PublicId,
    pub turn_sequence: i64,
    pub event_count: i64,
    pub opening_events: Vec<AgentEvent>,
    pub latest_event: AgentEvent,
    pub latest_semantic_event: AgentEvent,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnWindow(EventWindow);

impl TurnWindow {
    pub fn new(before: Option<i64>, limit: Option<usize>) -> DomainResult<Self> {
        let limit = limit.unwrap_or(25);
        if !(1..=100).contains(&limit) {
            return Err(DomainError::validation("turn limit must be in 1..=100"));
        }
        EventWindow::new(None, Some(before.unwrap_or(0)), Some(limit)).map(Self)
    }
    pub fn boundary(self) -> i64 {
        self.0.boundary()
    }
    pub fn fetch_limit(self) -> i64 {
        self.0.fetch_limit()
    }
    pub fn finish(self, mut rows: Vec<AgentTurn>) -> DomainResult<TurnPage> {
        let has_more = self.0.trim(&mut rows, |turn| turn.turn_sequence)?;
        Ok(TurnPage {
            next_before_turn_sequence: rows
                .last()
                .filter(|_| has_more)
                .map(|turn| turn.turn_sequence),
            data: rows,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TurnPage {
    pub data: Vec<AgentTurn>,
    pub next_before_turn_sequence: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_directions_visit_each_sequence_once_even_with_gaps() {
        for mask in 0..256 {
            let log: Vec<i64> = (1..=8).filter(|n| (mask >> (n - 1)) & 1 == 1).collect();
            for limit in 1..=9 {
                for older in [false, true] {
                    let mut cursor = 0;
                    let mut visited = Vec::new();
                    for _ in 0..=log.len() {
                        let query =
                            EventWindow::new(Some(cursor), older.then_some(cursor), Some(limit))
                                .unwrap();
                        let candidates: Vec<_> = if older {
                            log.iter()
                                .rev()
                                .copied()
                                .filter(|n| cursor == 0 || *n < cursor)
                                .take(query.fetch_limit() as usize)
                                .collect()
                        } else {
                            log.iter()
                                .copied()
                                .filter(|n| *n > cursor)
                                .take(query.fetch_limit() as usize)
                                .collect()
                        };
                        let page = query.finish(candidates, |n| *n).unwrap();
                        assert!(page.data.windows(2).all(|p| p[0] < p[1]));
                        if older {
                            visited.splice(0..0, page.data);
                        } else {
                            visited.extend(page.data);
                        }
                        if !page.has_more {
                            assert_eq!(page.next_before_sequence, None);
                            break;
                        }
                        cursor = if older {
                            page.next_before_sequence.unwrap()
                        } else {
                            page.next_after_sequence
                        };
                    }
                    assert_eq!(visited, log);
                }
            }
        }
    }

    #[test]
    fn out_of_range_or_non_advancing_windows_are_rejected() {
        for n in [-1, MAX_AGENT_SEQUENCE + 1] {
            assert!(EventWindow::new(Some(n), None, None).is_err());
            assert!(TurnWindow::new(Some(n), None).is_err());
        }
        let q = EventWindow::new(Some(99), Some(8), Some(2)).unwrap();
        assert_eq!(
            q.finish(Vec::<i64>::new(), |n| *n)
                .unwrap()
                .next_after_sequence,
            8
        );
        for keys in [
            vec![8],
            vec![7, 6, 6],
            vec![7, 5, 6],
            vec![7, 6, 5, 4],
            vec![0],
        ] {
            assert!(q.finish(keys, |n| *n).is_err());
        }
    }
}
