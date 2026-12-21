use crate::context::AppDeps;
use cobordum_domain::audit::{
    AuditCategory, AuditChainVerification, AuditCheckpoint, AuditEntry, AuditOutcome,
    AuditRecordInput, verify_audit_chain,
};
use cobordum_domain::error::DomainResult;
use cobordum_domain::public_id::PublicId;
use std::sync::Arc;

/// Tamper-evident audit logging service backed by SHA3-256 hash chaining + ML-DSA-65 signed checkpoints.
#[derive(Clone)]
pub struct AuditService {
    deps: Arc<AppDeps>,
}

impl std::fmt::Debug for AuditService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditService").finish()
    }
}

impl AuditService {
    pub fn new(deps: Arc<AppDeps>) -> Self {
        Self { deps }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record(
        &self,
        org_id: Option<PublicId>,
        project_id: Option<PublicId>,
        actor_id: Option<PublicId>,
        category: AuditCategory,
        action: impl Into<String>,
        resource_id: Option<String>,
        outcome: AuditOutcome,
        sandbox_zone: Option<&str>,
        details: serde_json::Value,
    ) -> DomainResult<AuditEntry> {
        let cat_label = serde_json::to_string(&category)
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned();
        let entry = self
            .deps
            .audit_log
            .append(AuditRecordInput {
                org_id,
                project_id,
                actor_id,
                category,
                action: action.into(),
                resource_id,
                outcome,
                trace_id: None,
                sandbox_zone: sandbox_zone.map(str::to_owned),
                details,
                occurred_at: self.deps.clock.now(),
            })
            .await?;
        self.deps.metrics.record_audit_entry(&cat_label);
        Ok(entry)
    }

    pub async fn list(
        &self,
        org_id: Option<PublicId>,
        after_sequence: u64,
        limit: usize,
    ) -> DomainResult<Vec<AuditEntry>> {
        self.deps
            .audit_log
            .list(org_id, after_sequence, limit)
            .await
    }

    /// Verifies the full SHA3-256 hash chain and signs a NIST FIPS 204 ML-DSA-65 checkpoint if requested.
    pub async fn verify_and_checkpoint(
        &self,
        create_checkpoint: bool,
    ) -> DomainResult<(AuditChainVerification, Option<AuditCheckpoint>)> {
        let entries = self.deps.audit_log.list(None, 0, 5000).await?;
        let verification = verify_audit_chain(&entries);
        if verification.valid && create_checkpoint && verification.tip_sequence > 0 {
            let msg = format!(
                "cobordum-audit-checkpoint-v1:{}:{}",
                verification.tip_sequence, verification.tip_hash
            );
            let sig = self.deps.pqc_signer.sign_hybrid(msg.as_bytes())?;
            let cp = AuditCheckpoint {
                sequence: verification.tip_sequence,
                tip_hash: verification.tip_hash.clone(),
                signed_at: self.deps.clock.now(),
                signer_key_id: self.deps.pqc_signer.key_id().to_owned(),
                hybrid_signature_b64: sig,
            };
            self.deps.audit_log.save_checkpoint(cp.clone()).await?;
            return Ok((verification, Some(cp)));
        }
        let latest = self.deps.audit_log.latest_checkpoint().await?;
        Ok((verification, latest))
    }

    pub async fn verify_checkpoint_signature(&self, cp: &AuditCheckpoint) -> DomainResult<()> {
        let msg = format!(
            "cobordum-audit-checkpoint-v1:{}:{}",
            cp.sequence, cp.tip_hash
        );
        self.deps
            .pqc_signer
            .verify_hybrid(msg.as_bytes(), &cp.hybrid_signature_b64)
    }
}
