//! Prepare exactly the history and tool definitions the next request will carry.
use super::model_accounting::estimate_request_tokens;
use super::{
    AgentRecord, AgentRuntimeService, CompiledAgentConfig, build_messages_from_events,
    estimate_event_tokens, load_deferred_tools, summarize_event_brief, turn_lease,
};
use cobordum_domain::compaction::{
    AtomicGroup, CompactionCandidateEvent, estimate_text_tokens, plan_compaction,
    protected_opening_sequence, recent_tail_target_tokens,
};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock};
use cobordum_domain::model_limits::RequestBudget;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_ports::model_provider::{ModelChatMessage, ModelInvokeRequest};
use std::collections::BTreeMap;

pub(super) fn summary_message(summary: &str) -> ModelChatMessage {
    ModelChatMessage::User {
        content: format!("Prior conversation summary:\n{summary}"),
    }
}

/// Keep the longest recent suffix that fits after JSON escaping and framing.
/// Adding a character cannot reduce the estimate. Costing the new message and
/// its comma separately can overestimate the combined payload by one token.
fn bounded_summary(text: &str, room: u64, has_tail: bool) -> DomainResult<Option<String>> {
    let offsets: Vec<_> = text
        .char_indices()
        .rev()
        .take(4096)
        .map(|(i, _)| i)
        .collect();
    let mut low = 0;
    let mut high = offsets.len();
    while low < high {
        let n = (low + high).div_ceil(2);
        let mut encoded = serde_json::to_string(&summary_message(&text[offsets[n - 1]..]))
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if has_tail {
            encoded.push(',');
        }
        if estimate_text_tokens(&encoded) <= room {
            low = n;
        } else {
            high = n - 1;
        }
    }
    Ok((low > 0).then(|| text[offsets[low - 1]..].to_owned()))
}

impl AgentRuntimeService {
    pub(super) async fn prepare_model_history(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        owner: turn_lease::TurnOwner,
        opening_seq: i64,
        budget: RequestBudget,
        req: &mut ModelInvokeRequest,
    ) -> DomainResult<()> {
        // Everything through the latest checkpoint is already summarized. The
        // checkpoint itself has a later sequence and stays in the window.
        let summarized = match self.deps.events.latest_context_checkpoint(agent.id).await? {
            Some(AgentEvent {
                payload:
                    AgentEventPayload::ContextCheckpoint {
                        summarized_through_event_sequence,
                        ..
                    },
                ..
            }) => summarized_through_event_sequence,
            _ => 0,
        };
        let mut events = self.list_agent_events_after(agent.id, summarized).await?;
        let immediate_tools = req.tools.len();
        req.messages = build_messages_from_events(&events);
        load_deferred_tools(compiled, req);
        let Some(target) = budget.input_target() else {
            return Ok(());
        };
        let original = estimate_request_tokens(req)?;
        if original <= target {
            return Ok(());
        }
        let maximum = budget.maximum_input().unwrap_or(u64::MAX);

        // A continuation opens another lease but belongs to the same user
        // request. Its interaction response marker contains no answer. Keep
        // the original opening and all results through the final model call.
        let protected = protected_opening_sequence(&events, opening_seq);
        let (prior_through, prior_summary) = events
            .iter()
            .rev()
            .find_map(|ev| {
                if let AgentEventPayload::ContextCheckpoint {
                    summarized_through_event_sequence,
                    summary,
                    ..
                } = &ev.payload
                {
                    Some((*summarized_through_event_sequence, Some(summary.clone())))
                } else {
                    None
                }
            })
            .unwrap_or_default();
        events.retain(|ev| {
            ev.sequence > prior_through && ev.event_kind != AgentEventKind::ContextCheckpoint
        });

        let mut candidates = Vec::new();
        let mut atomic_groups = Vec::new();
        let mut pending_call_seq = BTreeMap::new();
        for ev in &events {
            if let AgentEventPayload::ModelOutput { content_blocks, .. } = &ev.payload {
                for b in content_blocks {
                    if let ContentBlock::ToolCall { tool_call_id, .. } = b {
                        pending_call_seq.insert(*tool_call_id, ev.sequence);
                    }
                }
            } else if let AgentEventPayload::ToolResult { tool_call_id, .. } = &ev.payload
                && let Some(start_seq) = pending_call_seq.remove(tool_call_id)
            {
                atomic_groups.push(AtomicGroup {
                    start_seq,
                    end_seq: ev.sequence,
                });
            }
            candidates.push(CompactionCandidateEvent {
                sequence: ev.sequence,
                estimated_tokens: estimate_event_tokens(ev),
                is_safe_boundary: true,
            });
        }
        for start_seq in pending_call_seq.into_values() {
            atomic_groups.push(AtomicGroup {
                start_seq,
                end_seq: i64::MAX,
            });
        }

        // Try the preferred tail first. When schemas or message framing leave
        // too little room, retry with the last safe boundary before the opening.
        let mut previous_end = None;
        let original_messages = std::mem::take(&mut req.messages);
        for retain in [recent_tail_target_tokens(target), 0] {
            let Ok(plan) = plan_compaction(
                prior_through,
                protected,
                true,
                &candidates,
                &atomic_groups,
                retain,
            ) else {
                break;
            };
            let through = plan.event_sequence_end;
            if previous_end == Some(through) {
                break;
            }
            previous_end = Some(through);
            let (prefix, tail) =
                events.split_at(events.partition_point(|ev| ev.sequence <= through));
            req.messages = build_messages_from_events(tail);
            req.tools.truncate(immediate_tools);
            load_deferred_tools(compiled, req);
            let tail_tokens = estimate_request_tokens(req)?;
            if tail_tokens >= maximum {
                continue;
            }
            let usable = if tail_tokens.saturating_add(64) <= target {
                target
            } else {
                maximum
            };
            let summary = prior_summary
                .iter()
                .cloned()
                .chain(prefix.iter().filter_map(summarize_event_brief))
                .collect::<Vec<_>>()
                .join("\n");
            let room = usable.saturating_sub(tail_tokens);
            let Some(summary) = bounded_summary(&summary, room, !req.messages.is_empty())? else {
                continue;
            };
            req.messages.insert(0, summary_message(&summary));
            let preview = estimate_request_tokens(req)?;
            if preview > maximum || preview >= original {
                continue;
            }
            let mut checkpoint = AgentEvent {
                id: PublicId::new(IdKind::AgentEvent),
                org_id: agent.org_id,
                project_id: agent.project_id,
                agent_id: agent.id,
                agent_profile_id: agent.agent_profile_id,
                parent_agent_id: agent.parent_agent_id,
                root_agent_id: agent.root_agent_id,
                turn_id: owner.turn_id,
                turn_sequence: agent.turn_counter,
                is_opening_event: false,
                sequence: 0,
                event_kind: AgentEventKind::ContextCheckpoint,
                created_at: self.deps.clock.now(),
                payload: AgentEventPayload::ContextCheckpoint {
                    context_checkpoint_id: PublicId::new(IdKind::ContextCheckpoint),
                    summarized_through_event_sequence: through,
                    summary,
                },
            };
            let mut tx = self.deps.resources.begin_resource_write().await?;
            Self::lock_running_turn(&mut *tx, agent).await?;
            Self::require_active_lease(&mut *tx, agent.id, owner.lock_id).await?;
            tx.append_sequenced_event(&mut checkpoint).await?;
            self.commit_events(tx, std::slice::from_ref(&checkpoint))
                .await?;
            return Ok(());
        }
        if original > maximum {
            return Err(DomainError::new(
                ErrorCode::RequestTooLarge,
                "no room for compacted history and verbatim input",
            ));
        }
        req.messages = original_messages;
        if previous_end.is_some() {
            req.tools.truncate(immediate_tools);
            load_deferred_tools(compiled, req);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_summary_agrees_with_exhaustive_encoded_suffix_search() {
        // All four-character strings over plain, escaped, CJK and multibyte
        // text. Compare each budget with a full scan of all candidate suffixes.
        let alphabet = ['a', '"', '\u{1}', '漢', '🪐'];
        for mut id in 0..alphabet.len().pow(4) {
            let text: String = (0..4)
                .map(|_| {
                    let c = alphabet[id % alphabet.len()];
                    id /= alphabet.len();
                    c
                })
                .collect();
            for has_tail in [false, true] {
                let costs: Vec<_> = text
                    .char_indices()
                    .map(|(i, _)| {
                        let suffix = &text[i..];
                        let message = summary_message(suffix);
                        let mut encoded = serde_json::to_string(&message).unwrap();
                        if has_tail {
                            encoded.push(',');
                        }
                        (suffix, estimate_text_tokens(&encoded))
                    })
                    .collect();
                for room in 0..=costs[0].1 + 1 {
                    let best = costs.iter().find(|(_, cost)| *cost <= room).map(|p| p.0);
                    let actual = bounded_summary(&text, room, has_tail).unwrap();
                    assert_eq!(actual.as_deref(), best, "{text:?} {room} {has_tail}");
                }
            }
        }
        let long = "漢".repeat(4097);
        let suffix = bounded_summary(&long, u64::MAX, false).unwrap().unwrap();
        assert_eq!(suffix.chars().count(), 4096);
    }
}
