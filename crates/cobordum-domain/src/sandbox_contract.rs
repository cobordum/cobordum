use crate::error::{DomainError, DomainResult};
use crate::permission::ToolPermissionMode;
use crate::public_id::PublicId;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Configurable sandbox isolation mode: Direct (standard Cobordum single-worker)
/// or DualSandbox (strict LLM Reasoning Sandbox <-> Contract Broker <-> Execution Sandbox).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxIsolationMode {
    /// Standard Cobordum execution: worker enforces tool permissions directly without dual-sandbox grant split.
    #[default]
    Direct,
    /// Hardened Dual-Sandbox isolation: LLM sandbox emits ExecutionIntents verified by ContractBroker
    /// with PQC-signed ExecutionGrants before ExecutionSandbox executes any tool.
    DualSandbox,
}

/// Strict architectural separation of execution zones in the Dual-Sandbox pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxZone {
    /// Reasoning zone: talks ONLY to configured LLM providers; zero machine/shell/exec-secret access.
    LlmReasoning,
    /// Contract Broker: validates intents against SandboxContract, enforces taint/permission/budget, mints PQC grants.
    ContractBroker,
    /// Execution zone: runs tools/commands/files; zero LLM keys or prompt-control state; requires signed ExecutionGrant.
    ToolExecution,
}

/// Information-flow taint provenance attached to intents and tool results.
/// Ordered strictly as a 3-point join-semilattice: `Trusted < Internal < Untrusted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLevel {
    /// Originated strictly from trusted system/config/verified operator instructions.
    Trusted,
    /// Originated from internal agent/platform state (between Trusted and Untrusted).
    Internal,
    /// Influenced by external/untrusted data (web_fetch, user uploads, repo code, MCP outputs).
    Untrusted,
}

impl TaintLevel {
    /// Monotonic taint lattice join (`Untrusted > Internal > Trusted`).
    /// Taint propagated across agent boundaries (`spawn_agent` / `send_agent_message`)
    /// can NEVER be downgraded or laundered from `Untrusted` to `Trusted`.
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Untrusted, _) | (_, Self::Untrusted) => Self::Untrusted,
            (Self::Internal, _) | (_, Self::Internal) => Self::Internal,
            (Self::Trusted, Self::Trusted) => Self::Trusted,
        }
    }
}

/// Pure taint lattice join helper (`Untrusted > Internal > Trusted`).
pub const fn join_taint(a: TaintLevel, b: TaintLevel) -> TaintLevel {
    a.join(b)
}

/// Secret exposure classification preventing exec-only secrets from ever leaking into the LLM sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretClassification {
    /// Only injected into the LLM Reasoning Sandbox (e.g. model provider API keys).
    LlmProviderOnly,
    /// Only injected into the Execution Sandbox (e.g. machine env secrets, git creds, MCP bearer tokens).
    ExecOnly,
    /// Shared metadata only (never raw secret bytes).
    MetadataOnly,
}

/// Fine-grained capabilities governed by a SandboxContract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ShellExec,
    ProcessControl,
    FileTransfer,
    MemoryRead,
    MemoryWrite,
    WebRead,
    McpCall,
    CustomToolCall,
    SubagentControl,
    MachineLifecycle,
    IntegrationRead,
    IntegrationWrite,
    HumanInteraction,
    ScheduleManage,
    TimeRead,
}

impl Capability {
    /// Capabilities that can cause external side effects or privilege escalation if driven by untrusted taint.
    pub const fn is_privileged_side_effect(self) -> bool {
        matches!(
            self,
            Self::ShellExec
                | Self::ProcessControl
                | Self::FileTransfer
                | Self::MemoryWrite
                | Self::McpCall
                | Self::CustomToolCall
                | Self::MachineLifecycle
                | Self::IntegrationWrite
        )
    }
}

/// Formal contract between the LLM Reasoning Sandbox and the Execution Sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxContract {
    pub contract_id: Uuid,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub config_id: PublicId,
    pub allowed_tools: BTreeSet<String>,
    pub allowed_capabilities: BTreeSet<Capability>,
    pub allowed_machines: BTreeSet<PublicId>,
    pub allowed_memory_stores_read: BTreeSet<String>,
    pub allowed_memory_stores_write: BTreeSet<String>,
    pub max_result_bytes: usize,
    pub grant_ttl_seconds: u64,
    /// When true, untrusted-taint intents requesting privileged side-effect capabilities MUST obtain human approval.
    pub require_human_approval_on_tainted_escalation: bool,
    /// Exact secret values that must NEVER cross back from ExecSandbox into LlmSandbox.
    #[serde(default, skip_serializing)]
    pub exec_only_secret_redactions: Vec<String>,
}

impl SandboxContract {
    /// Deterministic SHA3-256 digest binding every ExecutionGrant to this exact contract snapshot.
    pub fn digest(&self) -> String {
        let canonical = serde_json::json!({
            "v": 1,
            "contract_id": self.contract_id.to_string(),
            "org_id": self.org_id.encode(),
            "project_id": self.project_id.encode(),
            "agent_id": self.agent_id.encode(),
            "config_id": self.config_id.encode(),
            "allowed_tools": self.allowed_tools,
            "allowed_capabilities": self.allowed_capabilities,
            "allowed_machines": self.allowed_machines.iter().map(|m| m.encode()).collect::<Vec<_>>(),
            "allowed_memory_stores_read": self.allowed_memory_stores_read,
            "allowed_memory_stores_write": self.allowed_memory_stores_write,
            "max_result_bytes": self.max_result_bytes,
            "grant_ttl_seconds": self.grant_ttl_seconds,
            "require_human_approval_on_tainted_escalation": self.require_human_approval_on_tainted_escalation,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let mut h = Sha3_256::new();
        h.update(b"cobordum-sandbox-contract-v1:");
        h.update(&bytes);
        format!("sha3-256:{}", hex::encode(h.finalize()))
    }
}

/// Typed intent proposed by the LLM Reasoning Sandbox — NEVER directly executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionIntent {
    pub intent_id: Uuid,
    pub tool_call_id: PublicId,
    pub agent_id: PublicId,
    pub turn_id: PublicId,
    pub tool_name: String,
    pub capability: Capability,
    pub arguments: serde_json::Value,
    pub target_machine_id: Option<PublicId>,
    pub target_memory_store: Option<String>,
    pub taint: TaintLevel,
    pub idempotency_key: String,
    pub issued_at: DateTime<Utc>,
}

impl ExecutionIntent {
    pub fn canonical_hash(&self) -> String {
        let canonical = serde_json::json!({
            "v": 1,
            "intent_id": self.intent_id.to_string(),
            "tool_call_id": self.tool_call_id.encode(),
            "agent_id": self.agent_id.encode(),
            "turn_id": self.turn_id.encode(),
            "tool_name": self.tool_name,
            "capability": self.capability,
            "arguments": self.arguments,
            "target_machine_id": self.target_machine_id.map(|m| m.encode()),
            "target_memory_store": self.target_memory_store,
            "taint": self.taint,
            "idempotency_key": self.idempotency_key,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let mut h = Sha3_256::new();
        h.update(b"cobordum-exec-intent-v1:");
        h.update(&bytes);
        format!("sha3-256:{}", hex::encode(h.finalize()))
    }
}

/// Broker-attested, PQC-signed capability grant consumed by the Execution Sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionGrant {
    pub grant_id: Uuid,
    pub contract_id: Uuid,
    pub contract_digest: String,
    pub intent_id: Uuid,
    pub intent_hash: String,
    pub tool_call_id: PublicId,
    pub tool_name: String,
    pub capability: Capability,
    pub human_approved: bool,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signer_key_id: String,
    /// Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signature over `signing_payload()`.
    pub hybrid_signature_b64: String,
}

impl ExecutionGrant {
    pub fn signing_payload(&self) -> Vec<u8> {
        let canonical = serde_json::json!({
            "v": 1,
            "grant_id": self.grant_id.to_string(),
            "contract_id": self.contract_id.to_string(),
            "contract_digest": self.contract_digest,
            "intent_id": self.intent_id.to_string(),
            "intent_hash": self.intent_hash,
            "tool_call_id": self.tool_call_id.encode(),
            "tool_name": self.tool_name,
            "capability": self.capability,
            "human_approved": self.human_approved,
            "issued_at": self.issued_at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            "expires_at": self.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            "signer_key_id": self.signer_key_id,
        });
        let mut out = b"cobordum-exec-grant-v1:".to_vec();
        out.extend(serde_json::to_vec(&canonical).unwrap_or_default());
        out
    }

    pub fn verify_bounds(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        if now > self.expires_at {
            return Err(DomainError::contract_violation(
                "execution grant has expired",
            ));
        }
        if self.contract_id != contract.contract_id || self.contract_digest != contract.digest() {
            return Err(DomainError::contract_violation(
                "execution grant contract digest mismatch",
            ));
        }
        if self.intent_id != intent.intent_id || self.intent_hash != intent.canonical_hash() {
            return Err(DomainError::contract_violation(
                "execution grant intent hash mismatch",
            ));
        }
        if self.tool_name != intent.tool_name || self.capability != intent.capability {
            return Err(DomainError::contract_violation(
                "execution grant tool/capability mismatch",
            ));
        }
        Ok(())
    }
}

/// Decision produced by the Contract Broker evaluating an ExecutionIntent against a SandboxContract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ContractVerdict {
    Allow {
        contract_digest: String,
        intent_hash: String,
        grant_expires_at: DateTime<Utc>,
    },
    RequireHumanApproval {
        reason: String,
        contract_digest: String,
        intent_hash: String,
    },
    Deny {
        reason: String,
        contract_digest: String,
    },
}

fn tool_allowed_by_contract(allowed_tools: &BTreeSet<String>, tool_name: &str) -> bool {
    if allowed_tools.contains(tool_name) {
        return true;
    }
    if let Some(rest) = tool_name.strip_prefix("mcp__")
        && let Some((server, tool_part)) = rest.split_once("__")
        && !server.is_empty()
        && !tool_part.is_empty()
    {
        return allowed_tools.contains(&format!("mcp__{server}__*"));
    }
    false
}

/// Pure, deterministic Contract Broker policy evaluation (corresponds 1:1 to `formal/proof_02_dual_sandbox.smt2`).
pub fn evaluate_contract(
    contract: &SandboxContract,
    intent: &ExecutionIntent,
    permission_mode: ToolPermissionMode,
    human_approved: bool,
    now: DateTime<Utc>,
) -> ContractVerdict {
    let contract_digest = contract.digest();
    let intent_hash = intent.canonical_hash();

    if intent.agent_id != contract.agent_id {
        return ContractVerdict::Deny {
            reason: "intent agent_id does not match contract agent_id".to_owned(),
            contract_digest,
        };
    }
    if !tool_allowed_by_contract(&contract.allowed_tools, &intent.tool_name) {
        return ContractVerdict::Deny {
            reason: format!(
                "tool '{}' is not permitted by active sandbox contract",
                intent.tool_name
            ),
            contract_digest,
        };
    }
    if !contract.allowed_capabilities.contains(&intent.capability) {
        return ContractVerdict::Deny {
            reason: format!(
                "capability '{:?}' is not permitted by active sandbox contract",
                intent.capability
            ),
            contract_digest,
        };
    }
    if let Some(machine_id) = intent.target_machine_id
        && !contract.allowed_machines.is_empty()
        && !contract.allowed_machines.contains(&machine_id)
    {
        return ContractVerdict::Deny {
            reason: format!("machine '{}' is outside sandbox contract scope", machine_id),
            contract_digest,
        };
    }
    if let Some(store) = &intent.target_memory_store {
        match intent.capability {
            Capability::MemoryWrite if !contract.allowed_memory_stores_write.contains(store) => {
                return ContractVerdict::Deny {
                    reason: format!("memory store '{store}' is not write-permitted by contract"),
                    contract_digest,
                };
            }
            Capability::MemoryRead
                if !contract.allowed_memory_stores_read.contains(store)
                    && !contract.allowed_memory_stores_write.contains(store) =>
            {
                return ContractVerdict::Deny {
                    reason: format!("memory store '{store}' is not read-permitted by contract"),
                    contract_digest,
                };
            }
            _ => {}
        }
    }

    // Permission lattice (AlwaysDeny is dominant and can NEVER be bypassed)
    match permission_mode {
        ToolPermissionMode::AlwaysDeny => {
            return ContractVerdict::Deny {
                reason: format!(
                    "tool '{}' is blocked by always_deny policy",
                    intent.tool_name
                ),
                contract_digest,
            };
        }
        ToolPermissionMode::AlwaysAsk if !human_approved => {
            return ContractVerdict::RequireHumanApproval {
                reason: format!(
                    "tool '{}' requires explicit human approval (always_ask)",
                    intent.tool_name
                ),
                contract_digest,
                intent_hash,
            };
        }
        ToolPermissionMode::AlwaysAllow | ToolPermissionMode::AlwaysAsk => {}
    }

    // Taint containment: untrusted taint requesting privileged side-effect requires explicit human approval
    if contract.require_human_approval_on_tainted_escalation
        && intent.taint == TaintLevel::Untrusted
        && intent.capability.is_privileged_side_effect()
        && !human_approved
    {
        return ContractVerdict::RequireHumanApproval {
            reason: format!(
                "tainted intent requesting privileged capability '{:?}' requires human approval",
                intent.capability
            ),
            contract_digest,
            intent_hash,
        };
    }

    let ttl = contract.grant_ttl_seconds.clamp(5, 3600);
    ContractVerdict::Allow {
        contract_digest,
        intent_hash,
        grant_expires_at: now + Duration::seconds(ttl as i64),
    }
}

/// Contract-bounded, redacted, PQC-signed receipt returned from Execution Sandbox to Contract Broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResultReceipt {
    pub grant_id: Uuid,
    pub tool_call_id: PublicId,
    pub succeeded: bool,
    pub output_text: String,
    pub structured_data: Option<serde_json::Value>,
    pub artifact_ids: Vec<PublicId>,
    pub redacted_secret_count: usize,
    pub truncated: bool,
    pub duration_ms: u64,
    pub completed_at: DateTime<Utc>,
    pub signer_key_id: String,
    pub hybrid_signature_b64: String,
}

impl ExecutionResultReceipt {
    pub fn signing_payload(&self) -> Vec<u8> {
        let canonical = serde_json::json!({
            "v": 1,
            "grant_id": self.grant_id.to_string(),
            "tool_call_id": self.tool_call_id.encode(),
            "succeeded": self.succeeded,
            "output_text": self.output_text,
            "structured_data": self.structured_data,
            "artifact_ids": self.artifact_ids.iter().map(|a| a.encode()).collect::<Vec<_>>(),
            "redacted_secret_count": self.redacted_secret_count,
            "truncated": self.truncated,
            "duration_ms": self.duration_ms,
            "completed_at": self.completed_at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            "signer_key_id": self.signer_key_id,
        });
        let mut out = b"cobordum-exec-receipt-v1:".to_vec();
        out.extend(serde_json::to_vec(&canonical).unwrap_or_default());
        out
    }
}

/// Redacts all `exec_only` secrets from execution output before crossing back into the LLM Sandbox.
/// Build it once per result: a structured result can hold a million strings.
#[allow(missing_debug_implementations)] // It holds the secrets.
pub struct ExecSecretRedactor {
    /// Every readable form of the secrets, the longest first.
    forms: Vec<String>,
}

impl ExecSecretRedactor {
    pub fn new(secrets: &[String]) -> Self {
        // Tool results are JSON, and a text in them can be JSON again.
        let escaped = |text: &String| {
            let quoted = serde_json::Value::from(text.as_str()).to_string();
            quoted[1..quoted.len() - 1].to_owned()
        };
        let mut forms = BTreeSet::new();
        for secret in secrets.iter().filter(|secret| secret.len() >= 4) {
            let once = escaped(secret);
            forms.extend([escaped(&once), once, secret.clone()]);
        }
        // One secret can contain another. Removing the short one first would leave
        // the rest of the long one readable.
        let mut forms: Vec<_> = forms.into_iter().collect();
        forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
        Self { forms }
    }

    pub fn redact(&self, text: &str) -> (String, usize) {
        let mut output = text.to_owned();
        let mut count = 0usize;
        for form in &self.forms {
            // A search prepares the whole form first, however short the text.
            if form.len() > output.len() {
                continue;
            }
            let matches = output.matches(form).count();
            if matches > 0 {
                count += matches;
                output = output.replace(form, "[REDACTED_EXEC_SECRET]");
            }
        }
        (output, count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_id::IdKind;

    #[test]
    fn redaction_covers_escaped_and_overlapping_secrets() {
        let odd = "p4ss\"wo\\rd\nend";
        let inner = serde_json::json!({ "key": odd }).to_string();
        let result = serde_json::json!([{ "text": odd }, { "text": inner }]).to_string();
        let (text, count) = ExecSecretRedactor::new(&[odd.to_owned()]).redact(&result);
        assert_eq!(count, 2);
        assert!(!text.contains("p4ss") && !text.contains("end"), "{text}");
        assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());

        let secrets = ["admin".to_owned(), "admin-S3cret!".to_owned()];
        let (text, _) = ExecSecretRedactor::new(&secrets).redact("pw=admin-S3cret! user=admin");
        assert_eq!(
            text,
            "pw=[REDACTED_EXEC_SECRET] user=[REDACTED_EXEC_SECRET]"
        );
    }

    fn sample_contract(agent_id: PublicId) -> SandboxContract {
        SandboxContract {
            contract_id: Uuid::now_v7(),
            org_id: PublicId::new(IdKind::Organization),
            project_id: PublicId::new(IdKind::Project),
            agent_id,
            config_id: PublicId::new(IdKind::AgentConfig),
            allowed_tools: ["run_command", "get_current_time"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            allowed_capabilities: [Capability::ShellExec, Capability::TimeRead]
                .into_iter()
                .collect(),
            allowed_machines: BTreeSet::new(),
            allowed_memory_stores_read: BTreeSet::new(),
            allowed_memory_stores_write: BTreeSet::new(),
            max_result_bytes: 51_200,
            grant_ttl_seconds: 60,
            require_human_approval_on_tainted_escalation: true,
            exec_only_secret_redactions: vec!["super-secret-db-token".to_owned()],
        }
    }

    #[test]
    fn tainted_privileged_intent_requires_human_approval() {
        let agent_id = PublicId::new(IdKind::Agent);
        let contract = sample_contract(agent_id);
        let intent = ExecutionIntent {
            intent_id: Uuid::now_v7(),
            tool_call_id: PublicId::new(IdKind::ToolCall),
            agent_id,
            turn_id: PublicId::new(IdKind::AgentTurn),
            tool_name: "run_command".to_owned(),
            capability: Capability::ShellExec,
            arguments: serde_json::json!({"command": "echo hi"}),
            target_machine_id: None,
            target_memory_store: None,
            taint: TaintLevel::Untrusted,
            idempotency_key: "k1".to_owned(),
            issued_at: Utc::now(),
        };

        let verdict = evaluate_contract(
            &contract,
            &intent,
            ToolPermissionMode::AlwaysAllow,
            false,
            Utc::now(),
        );
        assert!(matches!(
            verdict,
            ContractVerdict::RequireHumanApproval { .. }
        ));

        let approved = evaluate_contract(
            &contract,
            &intent,
            ToolPermissionMode::AlwaysAllow,
            true,
            Utc::now(),
        );
        assert!(matches!(approved, ContractVerdict::Allow { .. }));

        // AlwaysDeny cannot be bypassed even with human_approved = true
        let denied = evaluate_contract(
            &contract,
            &intent,
            ToolPermissionMode::AlwaysDeny,
            true,
            Utc::now(),
        );
        assert!(matches!(denied, ContractVerdict::Deny { .. }));
    }

    #[test]
    fn mcp_server_wildcard_and_exact_tool_authorization() {
        let agent_id = PublicId::new(IdKind::Agent);
        let mut contract = sample_contract(agent_id);
        contract.allowed_tools.insert("mcp__github__*".to_owned());
        contract
            .allowed_tools
            .insert("mcp__jira__get_issue".to_owned());
        contract.allowed_capabilities.insert(Capability::McpCall);

        let make_mcp_intent = |tool_name: &str| ExecutionIntent {
            intent_id: Uuid::now_v7(),
            tool_call_id: PublicId::new(IdKind::ToolCall),
            agent_id,
            turn_id: PublicId::new(IdKind::AgentTurn),
            tool_name: tool_name.to_owned(),
            capability: Capability::McpCall,
            arguments: serde_json::json!({}),
            target_machine_id: None,
            target_memory_store: None,
            taint: TaintLevel::Trusted,
            idempotency_key: "mcp-k1".to_owned(),
            issued_at: Utc::now(),
        };

        // Wildcard matches any tool under mcp__github__*
        assert!(matches!(
            evaluate_contract(
                &contract,
                &make_mcp_intent("mcp__github__list_issues"),
                ToolPermissionMode::AlwaysAllow,
                false,
                Utc::now(),
            ),
            ContractVerdict::Allow { .. }
        ));
        // Exact tool match under jira succeeds
        assert!(matches!(
            evaluate_contract(
                &contract,
                &make_mcp_intent("mcp__jira__get_issue"),
                ToolPermissionMode::AlwaysAllow,
                false,
                Utc::now(),
            ),
            ContractVerdict::Allow { .. }
        ));
        // Different tool under jira without wildcard is denied
        assert!(matches!(
            evaluate_contract(
                &contract,
                &make_mcp_intent("mcp__jira__delete_issue"),
                ToolPermissionMode::AlwaysAllow,
                false,
                Utc::now(),
            ),
            ContractVerdict::Deny { .. }
        ));
        // Different server without wildcard is denied
        assert!(matches!(
            evaluate_contract(
                &contract,
                &make_mcp_intent("mcp__slack__post_message"),
                ToolPermissionMode::AlwaysAllow,
                false,
                Utc::now(),
            ),
            ContractVerdict::Deny { .. }
        ));
        // Malformed empty tool part is denied
        assert!(matches!(
            evaluate_contract(
                &contract,
                &make_mcp_intent("mcp__github__"),
                ToolPermissionMode::AlwaysAllow,
                false,
                Utc::now(),
            ),
            ContractVerdict::Deny { .. }
        ));
        // AlwaysDeny permission still dominates even when wildcard matches
        assert!(matches!(
            evaluate_contract(
                &contract,
                &make_mcp_intent("mcp__github__delete_repo"),
                ToolPermissionMode::AlwaysDeny,
                true,
                Utc::now(),
            ),
            ContractVerdict::Deny { .. }
        ));
    }

    #[test]
    fn redacts_exec_only_secrets_completely() {
        let (clean, count) = ExecSecretRedactor::new(&["super-secret-db-token".to_owned()])
            .redact("token is super-secret-db-token and again super-secret-db-token");
        assert_eq!(count, 2);
        assert!(!clean.contains("super-secret-db-token"));
        assert!(clean.contains("[REDACTED_EXEC_SECRET]"));
    }

    #[test]
    fn taint_lattice_join_is_strictly_monotonic_and_untrusted_absorbing() {
        let levels = [
            TaintLevel::Trusted,
            TaintLevel::Internal,
            TaintLevel::Untrusted,
        ];
        assert!(TaintLevel::Trusted < TaintLevel::Internal);
        assert!(TaintLevel::Internal < TaintLevel::Untrusted);

        for &a in &levels {
            // Identity & absorption
            assert_eq!(join_taint(TaintLevel::Trusted, a), a);
            assert_eq!(join_taint(a, TaintLevel::Trusted), a);
            assert_eq!(join_taint(TaintLevel::Untrusted, a), TaintLevel::Untrusted);
            assert_eq!(join_taint(a, TaintLevel::Untrusted), TaintLevel::Untrusted);
            // Idempotence
            assert_eq!(a.join(a), a);

            for &b in &levels {
                let ab = join_taint(a, b);
                // Monotonicity (never downgrades taint)
                assert!(ab >= a);
                assert!(ab >= b);
                // Commutativity
                assert_eq!(ab, join_taint(b, a));
                assert_eq!(ab, a.join(b));

                for &c in &levels {
                    // Associativity
                    assert_eq!(
                        join_taint(join_taint(a, b), c),
                        join_taint(a, join_taint(b, c))
                    );
                }
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn prop_taint_join_semilattice_laws(a_idx in 0usize..3, b_idx in 0usize..3, c_idx in 0usize..3) {
            let all = [TaintLevel::Trusted, TaintLevel::Internal, TaintLevel::Untrusted];
            let a = all[a_idx];
            let b = all[b_idx];
            let c = all[c_idx];

            let ab = join_taint(a, b);
            proptest::prop_assert!(ab >= a && ab >= b);
            proptest::prop_assert_eq!(ab, join_taint(b, a));
            proptest::prop_assert_eq!(join_taint(ab, c), join_taint(a, join_taint(b, c)));
            proptest::prop_assert_eq!(join_taint(TaintLevel::Untrusted, a), TaintLevel::Untrusted);
            proptest::prop_assert_eq!(join_taint(a, TaintLevel::Untrusted), TaintLevel::Untrusted);
        }
    }
}
