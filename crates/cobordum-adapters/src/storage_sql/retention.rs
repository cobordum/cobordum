//! Set-based removal of rows that can no longer change any outcome. One
//! statement decides and deletes, so no row can become relevant in between.
use super::transactions::db_error;
use super::{SqlBackend, fmt_ts};
use chrono::{DateTime, Utc};
use cobordum_domain::error::DomainResult;

/// A grant and its receipt share their ID and must disappear together: a
/// receipt is the evidence that its grant was used. Keep `running` grants,
/// whose external effect has an unknown outcome, and every grant whose tool
/// call has not finished. A finished call can never be claimed again. Include
/// grants removed with their project, whose receipts would otherwise stay.
pub(super) async fn execution_handoffs(
    backend: &SqlBackend,
    cutoff: DateTime<Utc>,
    limit: u32,
) -> DomainResult<u64> {
    macro_rules! purge {
        ($tool:expr) => {
            concat!(
                "DELETE FROM resources WHERE kind IN ('execution_grant','execution_receipt')
                 AND id IN (
                    SELECT g.id FROM (
                        SELECT id, created_at, ", $tool, " AS tool_id FROM resources
                        WHERE kind='execution_grant'
                          AND state IN ('completed','rejected','canceled')
                          AND created_at < $1 AND updated_at < $1
                    ) AS g WHERE NOT EXISTS (
                        SELECT 1 FROM resources t WHERE t.kind='tool_call' AND t.id=g.tool_id
                          AND t.deleted_at IS NULL AND COALESCE(t.state,'')<>'completed')
                    ORDER BY g.created_at, g.id LIMIT $2)"
            )
        };
    }
    let cutoff = fmt_ts(cutoff);
    let limit = i64::from(limit);
    let affected = match backend {
        SqlBackend::Sqlite(p) => sqlx::query(purge!("json_extract(payload,'$.tool_call_id')"))
            .bind(cutoff)
            .bind(limit)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
        SqlBackend::Postgres(p) => sqlx::query(purge!(pg_json!("->>'tool_call_id'")))
            .bind(cutoff)
            .bind(limit)
            .execute(p)
            .await
            .map_err(db_error)?
            .rows_affected(),
    };
    Ok(affected)
}

/// A report receipt only prevents a replayed frame from being applied twice.
/// A finished or removed process rejects every report without it. Any state
/// that is not known to be final keeps the receipt.
pub(super) async fn process_reports(
    backend: &SqlBackend,
    cutoff: DateTime<Utc>,
    limit: u32,
) -> DomainResult<u64> {
    const PURGE: &str = "DELETE FROM resources WHERE kind='daemon_process_report' AND id IN (
        SELECT r.id FROM resources r
        WHERE r.kind='daemon_process_report' AND r.state='committed' AND r.deleted_at IS NULL
          AND r.created_at < $1 AND NOT EXISTS (
            SELECT 1 FROM resources p WHERE p.kind='process' AND p.id=r.parent_id
              AND p.deleted_at IS NULL
              AND COALESCE(p.state,'') NOT IN ('exited','failed','killed','unknown'))
        ORDER BY r.created_at, r.id LIMIT $2)";
    macro_rules! run {
        ($pool:expr) => {
            sqlx::query(PURGE)
                .bind(fmt_ts(cutoff))
                .bind(i64::from(limit))
                .execute($pool)
                .await
                .map_err(db_error)?
                .rows_affected()
        };
    }
    Ok(match backend {
        SqlBackend::Sqlite(p) => run!(p),
        SqlBackend::Postgres(p) => run!(p),
    })
}
