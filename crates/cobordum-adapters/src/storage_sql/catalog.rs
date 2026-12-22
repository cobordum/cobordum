//! Serialize small catalog mutations on the parent. There may be no existing
//! entry to lock, and two different entry IDs may compete for the same name.
use super::transactions::{WriteTx, db_error};
use super::{SqlBackend, row_to_resource};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_ports::storage::StoredResource;
use std::collections::BTreeMap;

fn conflict() -> DomainError {
    DomainError::conflict("catalog changed during validation, retry the operation")
}

pub(super) async fn save(
    backend: &SqlBackend,
    parent: &StoredResource,
    siblings: &[StoredResource],
    entry: &StoredResource,
    snapshot: Option<&StoredResource>,
) -> DomainResult<()> {
    if entry.parent_id.as_ref() != Some(&parent.id)
        || parent.org_id != entry.org_id
        || entry.deleted_at.is_some()
        || parent.project_id.is_some() && parent.project_id != entry.project_id
        || snapshot.is_some_and(|row| {
            row.parent_id.as_ref() != Some(&entry.id)
                || row.org_id != entry.org_id
                || row.project_id != entry.project_id
                || row.deleted_at.is_some()
        })
    {
        return Err(DomainError::validation("invalid catalog scope"));
    }
    let mut tx = WriteTx::begin(backend).await?;
    if tx.get_for_update(&parent.kind, &parent.id).await?.as_ref() != Some(parent) {
        return Err(conflict());
    }
    macro_rules! select {
        () => {
            "SELECT * FROM resources WHERE kind = $1 AND parent_id = $2
        AND org_id IS NOT DISTINCT FROM $3 AND project_id IS NOT DISTINCT FROM $4
        AND deleted_at IS NULL ORDER BY id"
        };
    }
    macro_rules! load {
        ($tx:expr, $sql:expr) => {
            sqlx::query($sql)
                .bind(&entry.kind)
                .bind(&parent.id)
                .bind(&entry.org_id)
                .bind(&entry.project_id)
                .fetch_all(&mut **$tx)
                .await
                .map_err(db_error)?
                .iter()
                .map(row_to_resource)
                .collect::<DomainResult<Vec<_>>>()?
        };
    }
    let current = match &mut tx {
        WriteTx::Sqlite(tx) => load!(tx, select!()),
        WriteTx::Postgres(tx) => load!(tx, concat!(select!(), " FOR UPDATE")),
    };
    let expected: BTreeMap<_, _> = siblings.iter().map(|r| (&r.id, r)).collect();
    if current.len() != expected.len()
        || siblings.len() != expected.len()
        || current
            .iter()
            .any(|r| expected.get(&r.id).copied() != Some(r))
    {
        return Err(conflict());
    }
    if let Some(old) = expected.get(&entry.id) {
        let state = old
            .state
            .as_deref()
            .ok_or_else(|| DomainError::internal("catalog entry lacks state"))?;
        if old.created_at != entry.created_at || !tx.update_if_state(entry, state).await? {
            return Err(conflict());
        }
    } else if !tx.insert_once(entry).await? {
        return Err(conflict());
    }
    if let Some(row) = snapshot
        && !tx.insert_once(row).await?
    {
        return Err(conflict());
    }
    tx.commit().await
}
