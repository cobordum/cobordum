use crate::context::AppDeps;
use cobordum_domain::audit::{
    AuditCategory, AuditChainVerification, AuditCheckpoint, AuditEntry, AuditOutcome,
    AuditRecordInput,
};
use cobordum_domain::error::{DomainResult, ErrorCode};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::ResourceWritePort;
use std::sync::Arc;

/// Tamper-evident audit logging service backed by SHA3-256 hash chaining + ML-DSA-65 signed checkpoints.
#[derive(Clone)]
pub struct AuditService {
    pub(crate) deps: Arc<AppDeps>,
}

impl std::fmt::Debug for AuditService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditService").finish()
    }
}

fn checkpoint_mismatch(cp: &AuditCheckpoint) -> String {
    format!(
        "audit log does not match signed checkpoint at sequence {} (possible truncation or history rewrite)",
        cp.sequence
    )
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
        let action_str = action.into();
        let entry = self
            .deps
            .audit_log
            .append(AuditRecordInput {
                org_id,
                project_id,
                actor_id,
                category,
                action: action_str.clone(),
                resource_id,
                outcome,
                trace_id: None,
                sandbox_zone: sandbox_zone.map(str::to_owned),
                details,
                occurred_at: self.deps.clock.now(),
            })
            .await
            .inspect_err(|err| {
                tracing::error!(
                    action = %action_str,
                    category = %cat_label,
                    error = %err,
                    "failed to append tamper-evident audit log entry"
                );
            })?;
        self.deps.metrics.record_audit_entry(&cat_label);
        Ok(entry)
    }

    /// A successful API mutation, to commit through `commit_with_audit`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn succeeded(
        &self,
        org_id: Option<PublicId>,
        project_id: Option<PublicId>,
        actor_id: Option<PublicId>,
        category: AuditCategory,
        action: &str,
        resource_id: Option<String>,
        details: serde_json::Value,
    ) -> AuditRecordInput {
        AuditRecordInput {
            org_id,
            project_id,
            actor_id,
            category,
            action: action.to_owned(),
            resource_id,
            outcome: AuditOutcome::Succeeded,
            trace_id: None,
            sandbox_zone: Some("api".to_owned()),
            details,
            occurred_at: self.deps.clock.now(),
        }
    }

    /// Finish an existing resource transaction on the shared audit chain.
    /// No report, file, event or metric is published on append failure.
    pub(crate) async fn commit_with_audit(
        &self,
        mut tx: Box<dyn ResourceWritePort>,
        entries: Vec<AuditRecordInput>,
    ) -> DomainResult<()> {
        let mut categories = Vec::with_capacity(entries.len());
        for entry in entries {
            categories.push(serde_json::to_string(&entry.category).unwrap_or_default());
            let action = entry.action.clone();
            tx.stage_audit(entry).await.inspect_err(|err| {
                tracing::error!(%action, error = %err, "rolled back a change without its audit entry");
            })?;
        }
        tx.commit().await?;
        for category in categories {
            self.deps
                .metrics
                .record_audit_entry(category.trim_matches('"'));
        }
        Ok(())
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

    /// Verifies the full SHA3-256 hash chain (paginating across all entries) and verifies or signs
    /// a NIST FIPS 204 ML-DSA-65 checkpoint.
    pub async fn verify_and_checkpoint(
        &self,
        create_checkpoint: bool,
    ) -> DomainResult<(AuditChainVerification, Option<AuditCheckpoint>)> {
        self.verify(false, create_checkpoint).await
    }

    /// Verifies the latest checkpoint, its exact entry and everything after
    /// it, then signs the new tip. Earlier entries are not read. A rewrite
    /// there is only found by `verify_and_checkpoint`, so `valid` never stands
    /// for the full chain and `entries_checked` counts only the new entries.
    /// Without a checkpoint this is a full verification.
    pub async fn verify_since_checkpoint(
        &self,
    ) -> DomainResult<(AuditChainVerification, Option<AuditCheckpoint>)> {
        self.verify(true, true).await
    }

    /// An invalid chain must reach the operator, whoever asked.
    async fn verify(
        &self,
        since_checkpoint: bool,
        create_checkpoint: bool,
    ) -> DomainResult<(AuditChainVerification, Option<AuditCheckpoint>)> {
        let checked = self
            .verify_chain(since_checkpoint, create_checkpoint)
            .await?;
        if !checked.0.valid {
            let reason = checked.0.failure_reason.as_deref().unwrap_or_default();
            tracing::error!(
                sequence = checked.0.tip_sequence,
                reason,
                "audit chain verification failed"
            );
            self.deps.metrics.record_audit_verification_failure();
        }
        Ok(checked)
    }

    async fn verify_chain(
        &self,
        since_checkpoint: bool,
        create_checkpoint: bool,
    ) -> DomainResult<(AuditChainVerification, Option<AuditCheckpoint>)> {
        // Read the signed anchor first, then fix an upper bound. New audit
        // traffic must not keep this maintenance cycle chasing a moving tip.
        let latest = self.deps.audit_log.latest_checkpoint().await?;
        let (target_sequence, target_hash) = self.deps.audit_log.audit_tip().await?;
        let mut matches_checkpoint = false;
        let mut verification = AuditChainVerification::default();
        if since_checkpoint && let Some(cp) = &latest {
            matches_checkpoint = self
                .deps
                .audit_log
                .list(None, cp.sequence.saturating_sub(1), 1)
                .await?
                .first()
                .is_some_and(|entry| {
                    entry.sequence == cp.sequence
                        && entry.entry_hash == cp.tip_hash
                        && entry.recompute_hash() == cp.tip_hash
                });
            if matches_checkpoint {
                verification.tip_sequence = cp.sequence;
                verification.tip_hash.clone_from(&cp.tip_hash);
            } else {
                verification.valid = false;
                verification.failure_reason = Some(checkpoint_mismatch(cp));
            }
        }
        const PAGE_SIZE: u64 = 1000;
        while verification.valid && verification.tip_sequence < target_sequence {
            let limit = (target_sequence - verification.tip_sequence).min(PAGE_SIZE) as usize;
            let page = self
                .deps
                .audit_log
                .list(None, verification.tip_sequence, limit)
                .await?;
            verification.verify_next_page(&page);
            if !verification.valid {
                break;
            }
            if let Some(cp) = &latest {
                matches_checkpoint |= page
                    .iter()
                    .any(|entry| entry.sequence == cp.sequence && entry.entry_hash == cp.tip_hash);
            }
            if page.len() < limit {
                break;
            }
        }
        if verification.valid
            && (verification.tip_sequence != target_sequence
                || verification.tip_hash != target_hash)
        {
            verification.valid = false;
            verification.failure_reason = Some(format!(
                "audit log changed during verification at sequence {target_sequence}"
            ));
        }
        // Verify the existing signature and its exact entry before either
        // reusing it or signing a newer tip.
        if verification.valid
            && let Some(cp) = &latest
        {
            if let Err(e) = self.verify_checkpoint_signature(cp).await {
                verification.valid = false;
                verification.failure_reason =
                    Some(format!("PQC checkpoint signature verification failed: {e}"));
            } else if !matches_checkpoint {
                verification.valid = false;
                verification.failure_reason = Some(checkpoint_mismatch(cp));
            } else if cp.sequence == verification.tip_sequence {
                return Ok((verification, latest));
            }
        }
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
            match self.deps.audit_log.save_checkpoint(cp.clone()).await {
                Ok(()) => return Ok((verification, Some(cp))),
                Err(err) if err.code == ErrorCode::Conflict => {
                    // Another process may have signed the same prefix.
                    // Accept only a verifiable checkpoint for that exact tip.
                    let Some(stored) = self
                        .deps
                        .audit_log
                        .checkpoint_at(cp.sequence)
                        .await?
                        .filter(|stored| {
                            stored.sequence == cp.sequence && stored.tip_hash == cp.tip_hash
                        })
                    else {
                        return Err(err);
                    };
                    self.verify_checkpoint_signature(&stored).await?;
                    return Ok((verification, Some(stored)));
                }
                Err(err) => return Err(err),
            }
        }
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
