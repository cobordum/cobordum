//! Both backends use signed integers for audit positions. Reject an
//! unrepresentable cursor before it can wrap around to the first page.
use super::{SqlBackend, UnifiedSqlStore, WriteTx, db_error, fmt_ts, parse_dt_strict};
use async_trait::async_trait;
use cobordum_domain::MAX_EXACT_SEQUENCE;
use cobordum_domain::audit::{
    AuditCategory, AuditCheckpoint, AuditEntry, AuditOutcome, AuditRecordInput, GENESIS_AUDIT_HASH,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::AuditLogPort;
use sqlx::Row;

pub(super) fn stored_sequence(sequence: u64) -> DomainResult<i64> {
    i64::try_from(sequence)
        .ok()
        .filter(|n| (1..=MAX_EXACT_SEQUENCE).contains(n))
        .ok_or_else(|| DomainError::validation("audit sequence is outside the supported range"))
}

pub(super) const AUDIT_TIP_SQL: &str =
    "SELECT sequence, entry_hash FROM audit_entries ORDER BY sequence DESC LIMIT 1";

pub(super) fn audit_tip(row: Option<(i64, String)>) -> DomainResult<(u64, String)> {
    match row {
        None => Ok((0, GENESIS_AUDIT_HASH.to_owned())),
        Some((sequence, hash)) if (1..=MAX_EXACT_SEQUENCE).contains(&sequence) => {
            Ok((sequence as u64, hash))
        }
        Some(_) => Err(DomainError::internal("invalid audit tip sequence")),
    }
}

#[async_trait]
impl AuditLogPort for UnifiedSqlStore {
    async fn append(&self, input: AuditRecordInput) -> DomainResult<AuditEntry> {
        let _guard = self.audit_append_lock.lock().await;
        let mut tx = WriteTx::begin(&self.backend).await?;
        let entry = tx.append_audit(input).await?;
        tx.commit().await?;
        Ok(entry)
    }

    async fn audit_tip(&self) -> DomainResult<(u64, String)> {
        let tip = match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query_as(AUDIT_TIP_SQL).fetch_optional(p).await,
            SqlBackend::Postgres(p) => sqlx::query_as(AUDIT_TIP_SQL).fetch_optional(p).await,
        }
        .map_err(db_error)?;
        audit_tip(tip)
    }

    async fn list(
        &self,
        org_id: Option<PublicId>,
        after_sequence: u64,
        limit: usize,
    ) -> DomainResult<Vec<AuditEntry>> {
        if !(1..=5000).contains(&limit) {
            return Err(DomainError::validation("audit limit must be in 1..=5000"));
        }
        let after = if after_sequence == 0 {
            0
        } else {
            stored_sequence(after_sequence)?
        };
        let org = org_id.map(PublicId::encode);
        const SQL: &str = "SELECT sequence, org_id, project_id, actor_id, category, action,
                resource_id, outcome, trace_id, sandbox_zone, details, occurred_at, prev_hash, entry_hash
            FROM audit_entries WHERE sequence > $1 AND (CAST($2 AS TEXT) IS NULL OR org_id = $2)
            ORDER BY sequence ASC LIMIT $3";
        macro_rules! read {
            ($pool:expr) => {
                sqlx::query(SQL)
                    .bind(after)
                    .bind(org)
                    .bind(limit as i64)
                    .fetch_all($pool)
                    .await
                    .map_err(db_error)?
                    .into_iter()
                    .map(|r| {
                        parse_audit_entry(
                            r.try_get("sequence").map_err(db_error)?,
                            r.try_get("org_id").map_err(db_error)?,
                            r.try_get("project_id").map_err(db_error)?,
                            r.try_get("actor_id").map_err(db_error)?,
                            r.try_get("category").map_err(db_error)?,
                            r.try_get("action").map_err(db_error)?,
                            r.try_get("resource_id").map_err(db_error)?,
                            r.try_get("outcome").map_err(db_error)?,
                            r.try_get("trace_id").map_err(db_error)?,
                            r.try_get("sandbox_zone").map_err(db_error)?,
                            r.try_get("details").map_err(db_error)?,
                            r.try_get("occurred_at").map_err(db_error)?,
                            r.try_get("prev_hash").map_err(db_error)?,
                            r.try_get("entry_hash").map_err(db_error)?,
                        )
                    })
                    .collect()
            };
        }
        match &self.backend {
            SqlBackend::Sqlite(p) => read!(p),
            SqlBackend::Postgres(p) => read!(p),
        }
    }

    async fn save_checkpoint(&self, cp: AuditCheckpoint) -> DomainResult<()> {
        let sequence = stored_sequence(cp.sequence)?;
        const SQL: &str = "INSERT INTO audit_checkpoints
            (sequence, tip_hash, signed_at, signer_key_id, hybrid_signature_b64)
            VALUES ($1, $2, $3, $4, $5) ON CONFLICT(sequence) DO NOTHING";
        macro_rules! insert {
            ($pool:expr) => {
                sqlx::query(SQL)
                    .bind(sequence)
                    .bind(cp.tip_hash)
                    .bind(fmt_ts(cp.signed_at))
                    .bind(cp.signer_key_id)
                    .bind(cp.hybrid_signature_b64)
                    .execute($pool)
                    .await
                    .map_err(db_error)?
                    .rows_affected()
            };
        }
        let inserted = match &self.backend {
            SqlBackend::Sqlite(p) => insert!(p),
            SqlBackend::Postgres(p) => insert!(p),
        };
        if inserted == 0 {
            return Err(DomainError::conflict(format!(
                "audit checkpoint at sequence {sequence} already exists and is immutable"
            )));
        }
        Ok(())
    }

    async fn latest_checkpoint(&self) -> DomainResult<Option<AuditCheckpoint>> {
        self.read_checkpoint(None).await
    }

    async fn checkpoint_at(&self, sequence: u64) -> DomainResult<Option<AuditCheckpoint>> {
        self.read_checkpoint(Some(stored_sequence(sequence)?)).await
    }
}

impl UnifiedSqlStore {
    async fn read_checkpoint(
        &self,
        sequence: Option<i64>,
    ) -> DomainResult<Option<AuditCheckpoint>> {
        const SELECT: &str = "SELECT sequence, tip_hash, signed_at, signer_key_id, hybrid_signature_b64
            FROM audit_checkpoints WHERE $1 = sequence OR $1 IS NULL ORDER BY sequence DESC LIMIT 1";
        let row: Option<(i64, String, String, String, String)> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_as(SELECT)
                    .bind(sequence)
                    .fetch_optional(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_as(SELECT)
                    .bind(sequence)
                    .fetch_optional(p)
                    .await
            }
        }
        .map_err(db_error)?;
        let Some((seq, tip_hash, ts, signer_key_id, hybrid_signature_b64)) = row else {
            return Ok(None);
        };
        if !(1..=MAX_EXACT_SEQUENCE).contains(&seq) {
            return Err(DomainError::internal("invalid audit checkpoint sequence"));
        }
        Ok(Some(AuditCheckpoint {
            sequence: seq as u64,
            tip_hash,
            signed_at: parse_dt_strict(&ts, "audit_checkpoints.signed_at")?,
            signer_key_id,
            hybrid_signature_b64,
        }))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_audit_entry(
    seq: i64,
    org_id: Option<String>,
    project_id: Option<String>,
    actor_id: Option<String>,
    category_str: String,
    action: String,
    resource_id: Option<String>,
    outcome_str: String,
    trace_id: Option<String>,
    sandbox_zone: Option<String>,
    details_str: String,
    occurred_at_str: String,
    prev_hash: String,
    entry_hash: String,
) -> DomainResult<AuditEntry> {
    if !(1..=MAX_EXACT_SEQUENCE).contains(&seq) {
        return Err(DomainError::internal(format!(
            "corrupt audit_entries sequence {seq}"
        )));
    }
    let category: AuditCategory = serde_json::from_str(&category_str).map_err(|e| {
        DomainError::internal(format!("corrupt audit_entries category at seq {seq}: {e}"))
    })?;
    let outcome: AuditOutcome = serde_json::from_str(&outcome_str).map_err(|e| {
        DomainError::internal(format!("corrupt audit_entries outcome at seq {seq}: {e}"))
    })?;
    let details: serde_json::Value = serde_json::from_str(&details_str).map_err(|e| {
        DomainError::internal(format!(
            "corrupt audit_entries details JSON at seq {seq}: {e}"
        ))
    })?;
    let parsed_org_id = match org_id {
        Some(s) => Some(PublicId::parse_any(&s).map_err(|e| {
            DomainError::internal(format!("corrupt audit_entries org_id at seq {seq}: {e}"))
        })?),
        None => None,
    };
    let parsed_project_id = match project_id {
        Some(s) => Some(PublicId::parse_any(&s).map_err(|e| {
            DomainError::internal(format!(
                "corrupt audit_entries project_id at seq {seq}: {e}"
            ))
        })?),
        None => None,
    };
    let parsed_actor_id = match actor_id {
        Some(s) => Some(PublicId::parse_any(&s).map_err(|e| {
            DomainError::internal(format!("corrupt audit_entries actor_id at seq {seq}: {e}"))
        })?),
        None => None,
    };
    let occurred_at = parse_dt_strict(&occurred_at_str, "audit_entries.occurred_at")?;
    Ok(AuditEntry {
        sequence: seq as u64,
        org_id: parsed_org_id,
        project_id: parsed_project_id,
        actor_id: parsed_actor_id,
        category,
        action,
        resource_id,
        outcome,
        trace_id,
        sandbox_zone,
        details,
        occurred_at,
        prev_hash,
        entry_hash,
    })
}
