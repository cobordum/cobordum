use crate::error::{DomainError, DomainResult};
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

pub const GENESIS_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Auth,
    Rbac,
    Secret,
    Agent,
    ContractBroker,
    ExecutionSandbox,
    Interaction,
    MachineDaemon,
    Integration,
    Budget,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    Denied,
    PendingApproval,
    Succeeded,
    Failed,
}

/// Append-only, SHA3-256 hash-chained tamper-evident audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub org_id: Option<PublicId>,
    pub project_id: Option<PublicId>,
    pub actor_id: Option<PublicId>,
    pub category: AuditCategory,
    pub action: String,
    pub resource_id: Option<String>,
    pub outcome: AuditOutcome,
    pub trace_id: Option<String>,
    pub sandbox_zone: Option<String>,
    pub details: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordInput {
    pub org_id: Option<PublicId>,
    pub project_id: Option<PublicId>,
    pub actor_id: Option<PublicId>,
    pub category: AuditCategory,
    pub action: String,
    pub resource_id: Option<String>,
    pub outcome: AuditOutcome,
    pub trace_id: Option<String>,
    pub sandbox_zone: Option<String>,
    pub details: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

/// Signed post-quantum checkpoint over the audit chain tip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub sequence: u64,
    pub tip_hash: String,
    pub signed_at: DateTime<Utc>,
    pub signer_key_id: String,
    pub hybrid_signature_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub entries_checked: usize,
    pub tip_sequence: u64,
    pub tip_hash: String,
    pub failure_reason: Option<String>,
}

impl AuditEntry {
    /// Construct the next hash-chained entry from `prev_hash` and `sequence`.
    pub fn chain_next(sequence: u64, prev_hash: String, input: AuditRecordInput) -> Self {
        let entry_hash = compute_audit_entry_hash(sequence, &prev_hash, &input);
        Self {
            sequence,
            org_id: input.org_id,
            project_id: input.project_id,
            actor_id: input.actor_id,
            category: input.category,
            action: input.action,
            resource_id: input.resource_id,
            outcome: input.outcome,
            trace_id: input.trace_id,
            sandbox_zone: input.sandbox_zone,
            details: input.details,
            occurred_at: input.occurred_at,
            prev_hash,
            entry_hash,
        }
    }

    pub fn recompute_hash(&self) -> String {
        let input = AuditRecordInput {
            org_id: self.org_id,
            project_id: self.project_id,
            actor_id: self.actor_id,
            category: self.category,
            action: self.action.clone(),
            resource_id: self.resource_id.clone(),
            outcome: self.outcome,
            trace_id: self.trace_id.clone(),
            sandbox_zone: self.sandbox_zone.clone(),
            details: self.details.clone(),
            occurred_at: self.occurred_at,
        };
        compute_audit_entry_hash(self.sequence, &self.prev_hash, &input)
    }
}

/// Deterministic SHA3-256 hash over canonical fields (quantum-resistant Keccak sponge).
pub fn compute_audit_entry_hash(
    sequence: u64,
    prev_hash: &str,
    input: &AuditRecordInput,
) -> String {
    let canonical = serde_json::json!({
        "v": 1,
        "seq": sequence,
        "prev_hash": prev_hash,
        "org_id": input.org_id.map(|id| id.encode()),
        "project_id": input.project_id.map(|id| id.encode()),
        "actor_id": input.actor_id.map(|id| id.encode()),
        "category": input.category,
        "action": input.action,
        "resource_id": input.resource_id,
        "outcome": input.outcome,
        "trace_id": input.trace_id,
        "sandbox_zone": input.sandbox_zone,
        "details": input.details,
        "occurred_at": input.occurred_at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha3_256::new();
    hasher.update(b"cobordum-audit-v1:");
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

impl Default for AuditChainVerification {
    /// An empty chain starts at the genesis hash.
    fn default() -> Self {
        Self {
            valid: true,
            entries_checked: 0,
            tip_sequence: 0,
            tip_hash: GENESIS_AUDIT_HASH.to_owned(),
            failure_reason: None,
        }
    }
}

impl AuditChainVerification {
    /// Continue a full-chain verification across a page boundary. An error
    /// leaves the tip at the last verified entry and cannot be cleared by
    /// providing later pages.
    pub fn verify_next_page(&mut self, entries: &[AuditEntry]) {
        if !self.valid {
            return;
        }
        for entry in entries {
            let expected_seq = u128::from(self.tip_sequence) + 1;
            let failure = if u128::from(entry.sequence) != expected_seq {
                format!(
                    "sequence gap or reorder: expected {expected_seq}, got {}",
                    entry.sequence
                )
            } else if entry.prev_hash != self.tip_hash {
                format!(
                    "broken hash chain at sequence {}: prev_hash mismatch",
                    entry.sequence
                )
            } else if entry.entry_hash != entry.recompute_hash() {
                format!(
                    "tampered entry detected at sequence {}: hash mismatch",
                    entry.sequence
                )
            } else {
                self.entries_checked += 1;
                self.tip_sequence = entry.sequence;
                self.tip_hash.clone_from(&entry.entry_hash);
                continue;
            };
            self.valid = false;
            self.failure_reason = Some(failure);
            return;
        }
    }
}

/// Verify a complete audit chain for strict sequence monotonicity and integrity.
pub fn verify_audit_chain(entries: &[AuditEntry]) -> AuditChainVerification {
    let mut verification = AuditChainVerification::default();
    verification.verify_next_page(entries);
    verification
}

pub fn ensure_valid_audit_chain(entries: &[AuditEntry]) -> DomainResult<AuditChainVerification> {
    let res = verify_audit_chain(entries);
    if res.valid {
        Ok(res)
    } else {
        Err(DomainError::internal(res.failure_reason.unwrap_or_else(
            || "audit chain verification failed".to_owned(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input(action: &str) -> AuditRecordInput {
        AuditRecordInput {
            org_id: None,
            project_id: None,
            actor_id: None,
            category: AuditCategory::ContractBroker,
            action: action.to_owned(),
            resource_id: Some("tcl_test".to_owned()),
            outcome: AuditOutcome::Allowed,
            trace_id: Some("trace-1".to_owned()),
            sandbox_zone: Some("contract_broker".to_owned()),
            details: serde_json::json!({"tool": "run_command"}),
            occurred_at: Utc::now(),
        }
    }

    #[test]
    fn page_boundaries_preserve_the_verified_prefix_and_first_error() {
        let first = AuditEntry::chain_next(1, GENESIS_AUDIT_HASH.to_owned(), sample_input("one"));
        let second = AuditEntry::chain_next(2, first.entry_hash.clone(), sample_input("two"));
        let third = AuditEntry::chain_next(3, second.entry_hash.clone(), sample_input("three"));
        let entries = [first, second, third];
        let mut pages = AuditChainVerification::default();
        for page in entries.chunks(2) {
            pages.verify_next_page(page);
        }
        assert_eq!(pages, verify_audit_chain(&entries));
        assert_eq!(pages.entries_checked, 3);

        let mut missing = AuditChainVerification::default();
        missing.verify_next_page(&entries[..1]);
        missing.verify_next_page(&entries[2..]);
        assert!(!missing.valid);
        assert_eq!(missing.tip_sequence, 1);
        assert_eq!(missing.tip_hash, entries[0].entry_hash);
        let failure = missing.clone();
        missing.verify_next_page(&entries[1..]);
        assert_eq!(missing, failure);
    }

    #[test]
    fn chain_detects_any_historical_tampering() {
        let e1 = AuditEntry::chain_next(1, GENESIS_AUDIT_HASH.to_owned(), sample_input("step1"));
        let e2 = AuditEntry::chain_next(2, e1.entry_hash.clone(), sample_input("step2"));
        let e3 = AuditEntry::chain_next(3, e2.entry_hash.clone(), sample_input("step3"));
        assert!(verify_audit_chain(&[e1.clone(), e2.clone(), e3.clone()]).valid);

        let mut tampered_e1 = e1;
        tampered_e1.action = "tampered".to_owned();
        let res = verify_audit_chain(&[tampered_e1, e2, e3]);
        assert!(!res.valid);
        assert!(res.failure_reason.unwrap().contains("tampered"));
    }
}
