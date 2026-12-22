//! Prepare a bounded model result from the **entire** policy-checked output.
//! Reserving an artifact ID has no side effects. The winning transaction
//! publishes the bytes with the first durable reference to that ID.
use super::*;
use cobordum_domain::guardrails::GuardrailPolicy;
use cobordum_ports::storage::ResourceWritePort;
use serde_json::Value;

pub(super) struct PendingArtifact {
    pub id: PublicId,
    bytes: Bytes,
    content_type: &'static str,
    taint: TaintLevel,
}

impl PendingArtifact {
    fn new(
        text: String,
        content_type: &'static str,
        limit: usize,
        taint: TaintLevel,
    ) -> (String, Self) {
        let id = PublicId::new(IdKind::Artifact);
        let suffix = format!(
            "\n\n[Output truncated: full {} bytes saved to /artifacts/{id}]",
            text.len()
        );
        // A narrower execution contract may leave room only for a prefix of
        // the marker. The signed artifact_ids field still contains the ID.
        let room = TOOL_RESULT_PREVIEW_BYTES.min(limit.saturating_sub(suffix.len()));
        let mut preview = text[..text.floor_char_boundary(room)].to_owned();
        preview.push_str(&suffix[..suffix.len().min(limit)]);
        (
            preview,
            Self {
                id,
                bytes: Bytes::from(text),
                content_type,
                taint,
            },
        )
    }

    pub(super) async fn stage(
        self,
        svc: &AgentRuntimeService,
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
        tool: &str,
    ) -> DomainResult<()> {
        let extension = if self.content_type == "application/json" {
            "json"
        } else {
            "txt"
        };
        svc.stage_artifact_with_id(
            tx,
            agent,
            self.id,
            self.content_type,
            Some(format!("{tool}-output.{extension}")),
            self.bytes,
            self.taint.join(artifacts::source_taint(tool)),
        )
        .await?;
        Ok(())
    }
}

pub(super) struct TerminalBlocks {
    pub blocks: Vec<ContentBlock>,
    pub spill: Option<PendingArtifact>,
}

impl From<Vec<ContentBlock>> for TerminalBlocks {
    fn from(blocks: Vec<ContentBlock>) -> Self {
        Self {
            blocks,
            spill: None,
        }
    }
}

fn hidden(block: &ContentBlock) -> bool {
    matches!(
        block,
        ContentBlock::StructuredData {
            exclude_from_model_context: true,
            ..
        }
    )
}

fn text_block(text: String) -> ContentBlock {
    ContentBlock::Text {
        text,
        metadata: None,
    }
}

impl TerminalBlocks {
    /// Custom callers can supply several independent blocks. Keep excluded
    /// blocks excluded. In particular never copy them to a readable artifact.
    pub(super) fn bound_visible(&mut self, taint: TaintLevel) -> DomainResult<()> {
        let visible = self.blocks.iter().filter(|b| !hidden(b));
        // Count the separators that model_result_text inserts too.
        let size = visible
            .clone()
            .enumerate()
            .fold(0usize, |size, (index, block)| {
                size.saturating_add(usize::from(index > 0))
                    .saturating_add(match block {
                        ContentBlock::Text { text, .. } => text.len(),
                        ContentBlock::StructuredData { value, .. } => value.to_string().len(),
                        _ => 0,
                    })
            });
        if size <= MAX_TOOL_RESULT_INLINE_BYTES {
            return Ok(());
        }
        if self.spill.is_some() {
            return Err(DomainError::internal(
                "prepared tool preview exceeds inline budget",
            ));
        }
        let visible = visible.collect::<Vec<_>>();
        let (body, content_type) = match visible.as_slice() {
            [ContentBlock::Text { text, .. }] => (text.clone(), "text/plain"),
            [ContentBlock::StructuredData { value, .. }] => (value.to_string(), "application/json"),
            _ => (
                serde_json::to_string(&visible)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                "application/json",
            ),
        };
        let (preview, spill) =
            PendingArtifact::new(body, content_type, MAX_TOOL_RESULT_INLINE_BYTES, taint);
        self.blocks.retain(hidden);
        self.blocks.insert(0, text_block(preview));
        self.spill = Some(spill);
        Ok(())
    }
}

/// A built-in tool's text is its complete model answer. Structured data
/// supplies a second representation, often an exact copy of the text.
pub(super) struct ToolOutput {
    pub outcome: ToolCallOutcome,
    pub text: String,
    pub structured: Option<Value>,
    pub taint: TaintLevel,
    pub triggered: Vec<String>,
    pub spill: Option<PendingArtifact>,
}

impl ToolOutput {
    pub(super) fn denied(reason: String) -> Self {
        Self {
            outcome: ToolCallOutcome::Denied,
            text: reason,
            structured: None,
            taint: TaintLevel::Trusted,
            triggered: vec![],
            spill: None,
        }
    }

    pub(super) fn checked(
        policy: &GuardrailPolicy,
        outcome: ToolCallOutcome,
        text: String,
        mut structured: Option<Value>,
        taint: TaintLevel,
        limit: usize,
    ) -> Self {
        let check = evaluate_text_guardrails(policy, &text, taint);
        let mut triggered: Vec<_> = check.violations.into_iter().map(|v| v.rule_id).collect();
        let mut allowed = check.allowed && !check.require_approval;
        let mut level = check.resulting_taint;
        let extra = structured.as_ref().map(Value::to_string);
        // Inspect distinct structured representations even when they won't
        // fit. Unique metadata may still affect the decision or taint.
        if let Some(raw) = extra.as_deref().filter(|s| *s != text) {
            let other = evaluate_text_guardrails(policy, raw, level);
            level = level.join(other.resulting_taint);
            allowed &= other.allowed && !other.require_approval;
            for v in other.violations {
                if !triggered.contains(&v.rule_id) {
                    triggered.push(v.rule_id);
                }
            }
            if other.sanitized_text.is_some() {
                structured = None;
            }
        }
        if !allowed {
            return Self {
                taint: level,
                triggered,
                ..Self::denied("tool result blocked by outbound guardrail".to_owned())
            };
        }
        // Never reintroduce a removed substring through a raw mirror.
        if check.sanitized_text.is_some() {
            structured = None;
        }
        let text = check.sanitized_text.unwrap_or(text);
        let limit = limit.min(MAX_TOOL_RESULT_INLINE_BYTES);
        if extra.is_some_and(|s| text.len().saturating_add(1).saturating_add(s.len()) > limit) {
            structured = None;
        }
        let (text, spill) = if text.len() > limit {
            let (preview, spill) = PendingArtifact::new(text, "text/plain", limit, level);
            (preview, Some(spill))
        } else {
            (text, None)
        };
        Self {
            outcome,
            text,
            structured,
            taint: level,
            triggered,
            spill,
        }
    }

    pub(super) fn into_blocks(self) -> TerminalBlocks {
        let mut blocks = vec![text_block(self.text)];
        if let Some(value) = self.structured {
            blocks.push(ContentBlock::StructuredData {
                value,
                exclude_from_model_context: false,
                metadata: None,
            });
        }
        TerminalBlocks {
            blocks,
            spill: self.spill,
        }
    }
}

pub(super) type RawToolResult = DomainResult<(String, Option<Value>, TaintLevel)>;

impl AgentRuntimeService {
    pub(super) fn direct_output(&self, raw: RawToolResult, taint: TaintLevel) -> ToolOutput {
        let (outcome, text, structured, observed) = match raw {
            Ok((text, structured, observed)) => {
                (ToolCallOutcome::Succeeded, text, structured, observed)
            }
            Err(err) => (
                ToolCallOutcome::Failed,
                err.message,
                None,
                TaintLevel::Trusted,
            ),
        };
        ToolOutput::checked(
            &self.deps.config.default_guardrails,
            outcome,
            text,
            structured,
            taint.join(observed),
            MAX_TOOL_RESULT_INLINE_BYTES,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cobordum_domain::guardrails::GuardrailAction;
    use serde_json::json;

    #[test]
    fn checked_text_and_structured_data_share_one_budget() {
        for size in [
            0, 1, 2, 7, 9, 10, 20, 21, 80, 81, 8191, 8192, 8193, 40960, 51200, 51201,
        ] {
            for limit in [0, 1, 2, 20, 72, 83, 8192, 51200] {
                let body = format!("{}{}", "猫".repeat(size / 3), "x".repeat(size % 3));
                let mirror = json!({"content":body});
                let result = ToolOutput::checked(
                    &GuardrailPolicy::default(),
                    ToolCallOutcome::Succeeded,
                    body.clone(),
                    Some(mirror.clone()),
                    TaintLevel::Trusted,
                    limit,
                );
                let structured_size = result
                    .structured
                    .as_ref()
                    .map_or(0, |v| v.to_string().len() + 1);
                assert!(result.text.len() + structured_size <= limit);
                assert_eq!(result.spill.is_some(), size > limit);
                assert_eq!(
                    result.structured.is_some(),
                    size + 1 + mirror.to_string().len() <= limit
                );
                if let Some(spill) = result.spill {
                    assert!(spill.bytes == body.as_bytes());
                    let prefix = result.text.split('\n').next().unwrap_or_default();
                    assert!(body.starts_with(prefix));
                    assert!(prefix.len() <= TOOL_RESULT_PREVIEW_BYTES);
                } else {
                    assert_eq!(result.text, body);
                }
            }
        }
    }

    #[test]
    fn independent_structured_policy_applies_to_failures_and_successes_before_spilling() {
        let marker = "123-45-6789";
        for action in [
            GuardrailAction::Block,
            GuardrailAction::RequireApproval,
            GuardrailAction::Redact,
        ] {
            let policy = GuardrailPolicy {
                pii_action: action,
                ..GuardrailPolicy::default()
            };
            for outcome in [ToolCallOutcome::Succeeded, ToolCallOutcome::Failed] {
                for sensitive_text in [true, false] {
                    let text = if sensitive_text { marker } else { "ok" };
                    let extra = if sensitive_text { "unrelated" } else { marker };
                    let result = ToolOutput::checked(
                        &policy,
                        outcome,
                        format!("{} {text}", "a".repeat(MAX_TOOL_RESULT_INLINE_BYTES)),
                        Some(json!({"extra":extra})),
                        TaintLevel::Internal,
                        MAX_TOOL_RESULT_INLINE_BYTES,
                    );
                    assert!(result.structured.is_none());
                    assert!(result.triggered.iter().any(|id| id == "pii.us_ssn"));
                    assert_eq!(result.taint, TaintLevel::Internal);
                    if action == GuardrailAction::Redact {
                        assert_eq!(result.outcome, outcome);
                        let Some(spill) = result.spill else {
                            panic!("missing checked artifact")
                        };
                        assert!(!String::from_utf8_lossy(&spill.bytes).contains(marker));
                    } else {
                        assert_eq!(result.outcome, ToolCallOutcome::Denied);
                        assert!(result.spill.is_none());
                    }
                }
            }
        }
    }

    #[test]
    fn custom_visible_block_spill_never_publishes_excluded_data() -> DomainResult<()> {
        let hidden = ContentBlock::StructuredData {
            value: json!({"excluded":true}),
            exclude_from_model_context: true,
            metadata: None,
        };
        let payload = vec![
            text_block("a".repeat(MAX_TOOL_RESULT_INLINE_BYTES - 1)),
            ContentBlock::StructuredData {
                value: json!(0),
                exclude_from_model_context: false,
                metadata: None,
            },
        ];
        let mut blocks = payload.clone();
        blocks.insert(1, hidden.clone());
        let mut result = TerminalBlocks::from(blocks);
        result.bound_visible(TaintLevel::Internal)?;
        assert_eq!(result.blocks.len(), 2);
        assert_eq!(result.blocks[1], hidden);
        let Some(spill) = result.spill else {
            panic!("missing structured artifact")
        };
        assert_eq!(spill.content_type, "application/json");
        assert_eq!(spill.taint, TaintLevel::Internal);
        let visible: Vec<ContentBlock> = serde_json::from_slice(&spill.bytes)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        assert_eq!(visible, payload);
        assert!(!interactions::model_result_text(&result.blocks).contains("excluded"));
        Ok(())
    }
}
