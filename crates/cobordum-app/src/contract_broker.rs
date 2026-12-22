//! Optional Dual-Sandbox Contract Broker Service.
//!
//! Enforces strict cryptographic separation between Zone A (LLM Reasoning Sandbox) and
//! Zone B (Tool Execution Sandbox) when `SandboxIsolationMode::DualSandbox` is active:
//! - Validates `ExecutionIntent` against active `SandboxContract`
//! - Evaluates Guardrails + Tool Permission Lattice + Taint Containment
//! - Mints NIST FIPS 204 (ML-DSA-65) + Ed25519 hybrid-signed `ExecutionGrant`
//! - Verifies `ExecutionResultReceipt` signatures & redacts all `exec_only` secrets
//! - Logs EVERY verdict & receipt to the tamper-evident SHA3-256 Audit Ledger

use crate::audit_service::AuditService;
use crate::context::AppDeps;
use async_trait::async_trait;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::guardrails::evaluate_tool_execution_guardrails;
use cobordum_domain::permission::ToolPermissionMode;
use cobordum_domain::sandbox_contract::{
    ContractVerdict, ExecSecretRedactor, ExecutionGrant, ExecutionIntent, ExecutionResultReceipt,
    SandboxContract, evaluate_contract,
};
use cobordum_ports::sandbox_zone::{BrokerDecision, ContractBrokerPort};
use std::sync::Arc;

#[derive(Clone)]
pub struct ContractBrokerService {
    deps: Arc<AppDeps>,
    audit: AuditService,
}

impl std::fmt::Debug for ContractBrokerService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContractBrokerService").finish()
    }
}

impl ContractBrokerService {
    pub fn new(deps: Arc<AppDeps>, audit: AuditService) -> Self {
        Self { deps, audit }
    }

    /// Evaluates Guardrails + SandboxContract + Permission Lattice and mints a PQC-signed ExecutionGrant.
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_and_mint_grant(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        permission_mode: ToolPermissionMode,
        human_approved: bool,
        turn_tool_calls_so_far: u32,
        consecutive_tool_errors: u32,
    ) -> DomainResult<BrokerDecision> {
        self.evaluate_and_report_grant(
            contract,
            intent,
            permission_mode,
            human_approved,
            turn_tool_calls_so_far,
            consecutive_tool_errors,
            &mut Vec::new(),
        )
        .await
    }

    /// Keep evaluation evidence and the broker verdict tied to the same
    /// guardrail evaluation, including blocked requests and audit-only rules.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn evaluate_and_report_grant(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        permission_mode: ToolPermissionMode,
        human_approved: bool,
        turn_tool_calls_so_far: u32,
        consecutive_tool_errors: u32,
        triggered_guardrails: &mut Vec<String>,
    ) -> DomainResult<BrokerDecision> {
        // 1. Evaluate Guardrails (dangerous commands, loop breakers, domain policies)
        let gr = evaluate_tool_execution_guardrails(
            &self.deps.config.default_guardrails,
            &intent.tool_name,
            &intent.arguments,
            turn_tool_calls_so_far,
            consecutive_tool_errors,
            intent.taint,
        );
        for v in &gr.violations {
            triggered_guardrails.push(v.rule_id.clone());
            let cat = serde_json::to_string(&v.category)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned();
            let act = serde_json::to_string(&v.action)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned();
            self.deps.metrics.record_guardrail_trigger(&cat, &act);
        }
        if !gr.allowed {
            let reason = gr
                .violations
                .iter()
                .map(|v| format!("{}: {}", v.rule_id, v.description))
                .collect::<Vec<_>>()
                .join("; ");
            self.deps
                .metrics
                .record_contract_verdict("guardrail_blocked");
            let _ = self
                .audit
                .record(
                    Some(contract.org_id),
                    Some(contract.project_id),
                    None,
                    AuditCategory::ContractBroker,
                    "contract_broker.guardrail_blocked",
                    Some(intent.tool_call_id.encode()),
                    AuditOutcome::Denied,
                    Some("contract_broker"),
                    serde_json::json!({
                        "tool": intent.tool_name,
                        "violations": gr.violations,
                    }),
                )
                .await;
            return Ok(BrokerDecision::Denied { reason });
        }
        // A guardrail may strengthen an allow decision. A denied call
        // must never leave the worker waiting for an unusable approval.
        let now = self.deps.clock.now();
        let verdict = evaluate_contract(contract, intent, permission_mode, human_approved, now);
        if gr.require_approval
            && !human_approved
            && !matches!(verdict, ContractVerdict::Deny { .. })
        {
            let reason = gr
                .violations
                .iter()
                .map(|v| format!("{}: {}", v.rule_id, v.description))
                .collect::<Vec<_>>()
                .join("; ");
            self.deps
                .metrics
                .record_contract_verdict("guardrail_require_approval");
            let _ = self
                .audit
                .record(
                    Some(contract.org_id),
                    Some(contract.project_id),
                    None,
                    AuditCategory::ContractBroker,
                    "contract_broker.guardrail_require_approval",
                    Some(intent.tool_call_id.encode()),
                    AuditOutcome::PendingApproval,
                    Some("contract_broker"),
                    serde_json::json!({
                        "tool": intent.tool_name,
                        "violations": gr.violations,
                    }),
                )
                .await;
            return Ok(BrokerDecision::RequireHumanApproval { reason });
        }

        match verdict {
            ContractVerdict::Allow {
                contract_digest,
                intent_hash,
                grant_expires_at,
            } => {
                let mut grant = ExecutionGrant {
                    grant_id: self.deps.ids.next_uuid(),
                    contract_id: contract.contract_id,
                    contract_digest,
                    intent_id: intent.intent_id,
                    intent_hash,
                    tool_call_id: intent.tool_call_id,
                    tool_name: intent.tool_name.clone(),
                    capability: intent.capability,
                    human_approved,
                    issued_at: now,
                    expires_at: grant_expires_at,
                    signer_key_id: self.deps.pqc_signer.key_id().to_owned(),
                    hybrid_signature_b64: String::new(),
                };
                let payload = grant.signing_payload();
                grant.hybrid_signature_b64 = self.deps.pqc_signer.sign_hybrid(&payload)?;
                self.deps.metrics.record_contract_verdict("granted");
                let _ = self
                    .audit
                    .record(
                        Some(contract.org_id),
                        Some(contract.project_id),
                        None,
                        AuditCategory::ContractBroker,
                        "contract_broker.grant_minted",
                        Some(intent.tool_call_id.encode()),
                        AuditOutcome::Allowed,
                        Some("contract_broker"),
                        serde_json::json!({
                            "grant_id": grant.grant_id,
                            "contract_digest": grant.contract_digest,
                            "intent_hash": grant.intent_hash,
                            "tool": grant.tool_name,
                            "capability": grant.capability,
                            "pqc_alg": self.deps.pqc_signer.algorithm_name(),
                        }),
                    )
                    .await;
                Ok(BrokerDecision::Granted(grant))
            }
            ContractVerdict::RequireHumanApproval { reason, .. } => {
                self.deps
                    .metrics
                    .record_contract_verdict("require_approval");
                let _ = self
                    .audit
                    .record(
                        Some(contract.org_id),
                        Some(contract.project_id),
                        None,
                        AuditCategory::ContractBroker,
                        "contract_broker.require_approval",
                        Some(intent.tool_call_id.encode()),
                        AuditOutcome::PendingApproval,
                        Some("contract_broker"),
                        serde_json::json!({
                            "tool": intent.tool_name,
                            "reason": reason,
                        }),
                    )
                    .await;
                Ok(BrokerDecision::RequireHumanApproval { reason })
            }
            ContractVerdict::Deny { reason, .. } => {
                self.deps.metrics.record_contract_verdict("denied");
                let _ = self
                    .audit
                    .record(
                        Some(contract.org_id),
                        Some(contract.project_id),
                        None,
                        AuditCategory::ContractBroker,
                        "contract_broker.denied",
                        Some(intent.tool_call_id.encode()),
                        AuditOutcome::Denied,
                        Some("contract_broker"),
                        serde_json::json!({
                            "tool": intent.tool_name,
                            "reason": reason,
                        }),
                    )
                    .await;
                Ok(BrokerDecision::Denied { reason })
            }
        }
    }

    /// Execution Sandbox side: verifies PQC-signed ExecutionGrant bounds & signature before executing.
    pub fn verify_grant_in_exec_sandbox(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
    ) -> DomainResult<()> {
        let now = self.deps.clock.now();
        grant.verify_bounds(contract, intent, now)?;
        let payload = grant.signing_payload();
        self.deps
            .pqc_signer
            .verify_hybrid(&payload, &grant.hybrid_signature_b64)?;
        Ok(())
    }

    /// Execution Sandbox side: constructs a bounded, redacted, PQC-signed ExecutionResultReceipt.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_execution_receipt(
        &self,
        contract: &SandboxContract,
        grant: &ExecutionGrant,
        succeeded: bool,
        raw_output: &str,
        structured_data: Option<serde_json::Value>,
        artifact_ids: Vec<cobordum_domain::public_id::PublicId>,
        duration_ms: u64,
    ) -> DomainResult<ExecutionResultReceipt> {
        let (text, structured, removed) =
            Self::redact_output(contract, raw_output, structured_data);
        self.seal_redacted_receipt(
            contract,
            grant,
            succeeded,
            text,
            structured,
            artifact_ids,
            duration_ms,
            removed,
            false,
        )
    }

    /// The runtime needs the full redacted result before deciding what can
    /// be persisted in an artifact. Never truncate before these checks.
    pub(crate) fn redact_output(
        contract: &SandboxContract,
        raw_output: &str,
        structured_data: Option<serde_json::Value>,
    ) -> (String, Option<serde_json::Value>, usize) {
        let redactor = ExecSecretRedactor::new(&contract.exec_only_secret_redactions);
        let (redacted, mut removed) = redactor.redact(raw_output);
        let structured = structured_data.map(|value| {
            let (value, n) = redact_json_secrets(value, &redactor);
            removed += n;
            value
        });
        (redacted, structured, removed)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_redacted_receipt(
        &self,
        contract: &SandboxContract,
        grant: &ExecutionGrant,
        succeeded: bool,
        mut output_text: String,
        mut structured_data: Option<serde_json::Value>,
        artifact_ids: Vec<cobordum_domain::public_id::PublicId>,
        duration_ms: u64,
        redacted_secret_count: usize,
        mut truncated: bool,
    ) -> DomainResult<ExecutionResultReceipt> {
        // This last check also protects direct users of seal_execution_receipt.
        // Count both representations against the same contract budget.
        let limit = contract.max_result_bytes;
        if output_text.len() > limit {
            output_text.truncate(output_text.floor_char_boundary(limit));
            truncated = true;
        }
        if structured_data
            .as_ref()
            .is_some_and(|v| v.to_string().len() > limit - output_text.len())
        {
            structured_data = None;
            truncated = true;
        }
        let mut receipt = ExecutionResultReceipt {
            grant_id: grant.grant_id,
            tool_call_id: grant.tool_call_id,
            succeeded,
            output_text,
            structured_data,
            artifact_ids,
            redacted_secret_count,
            truncated,
            duration_ms,
            completed_at: self.deps.clock.now(),
            signer_key_id: self.deps.pqc_signer.key_id().to_owned(),
            hybrid_signature_b64: String::new(),
        };
        let payload = receipt.signing_payload();
        receipt.hybrid_signature_b64 = self.deps.pqc_signer.sign_hybrid(&payload)?;
        Ok(receipt)
    }
}

/// Recursively redacts all `exec_only_secret_redactions` from every string value inside structured JSON tool results.
fn redact_json_secrets(
    value: serde_json::Value,
    redactor: &ExecSecretRedactor,
) -> (serde_json::Value, usize) {
    match value {
        serde_json::Value::String(s) => {
            let (redacted, cnt) = redactor.redact(&s);
            (serde_json::Value::String(redacted), cnt)
        }
        serde_json::Value::Array(items) => {
            let mut total = 0usize;
            let out = items
                .into_iter()
                .map(|item| {
                    let (v, c) = redact_json_secrets(item, redactor);
                    total += c;
                    v
                })
                .collect();
            (serde_json::Value::Array(out), total)
        }
        serde_json::Value::Object(map) => {
            let mut total = 0usize;
            let out = map
                .into_iter()
                .map(|(k, v)| {
                    let (rv, c) = redact_json_secrets(v, redactor);
                    total += c;
                    (k, rv)
                })
                .collect();
            (serde_json::Value::Object(out), total)
        }
        other => (other, 0),
    }
}

#[async_trait]
impl ContractBrokerPort for ContractBrokerService {
    async fn authorize_intent(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        permission_mode: ToolPermissionMode,
        human_approved: bool,
    ) -> DomainResult<BrokerDecision> {
        self.evaluate_and_mint_grant(contract, intent, permission_mode, human_approved, 0, 0)
            .await
    }

    async fn authorize_intent_with_counters(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        permission_mode: ToolPermissionMode,
        human_approved: bool,
        tool_calls_in_turn: u32,
        consecutive_errors: u32,
    ) -> DomainResult<BrokerDecision> {
        self.evaluate_and_mint_grant(
            contract,
            intent,
            permission_mode,
            human_approved,
            tool_calls_in_turn,
            consecutive_errors,
        )
        .await
    }

    async fn verify_receipt(
        &self,
        grant: &ExecutionGrant,
        receipt: &ExecutionResultReceipt,
    ) -> DomainResult<()> {
        if receipt.grant_id != grant.grant_id || receipt.tool_call_id != grant.tool_call_id {
            return Err(DomainError::contract_violation(
                "execution receipt does not match execution grant",
            ));
        }
        let payload = receipt.signing_payload();
        self.deps
            .pqc_signer
            .verify_hybrid(&payload, &receipt.hybrid_signature_b64)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacting_many_short_strings_takes_little_time() {
        // One forged reply of a tool server can hold a million strings.
        let secrets = ["x\"y\n".repeat(700)];
        let redactor = ExecSecretRedactor::new(&secrets);
        let value = serde_json::Value::from(vec!["a"; 200_000]);
        let started = std::time::Instant::now();
        let (redacted, count) = redact_json_secrets(value.clone(), &redactor);
        assert_eq!((redacted, count), (value, 0));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
