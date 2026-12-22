//! The live store row serializes all mutations, including creates, appends,
//! agent access changes, directory checks, counts and whole-store deletion.
//! SQLite takes its writer lock at BEGIN IMMEDIATE. PostgreSQL takes the
//! parent FOR UPDATE before inspecting any paths, including missing files.
use super::transactions::{WriteTx, db_error, on_connection};
use super::{SqlBackend, UnifiedSqlStore, fmt_ts, parse_dt_strict};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::memory::{
    MemoryStore, check_memory_delete_cas, check_memory_write_cas, content_digest,
    validate_memory_file_size, validate_memory_path,
};
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::{MemoryFileStorePort, MemoryFileWrite, StoredResource};

const STORE: &str = "memory_store";

impl WriteTx {
    pub(super) async fn delete_memory_file(
        &mut self,
        store_id: PublicId,
        path: &str,
        expected_digest: Option<&str>,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        let path = validate_memory_path(path)?;
        let (prior, store) = self.lock_store(store_id).await?;
        let current = self.file_digest(&prior.id, &path).await?;
        check_memory_delete_cas(current.as_deref(), expected_digest)?;
        let count = on_connection!(self, |conn| sqlx::query(
            "DELETE FROM memory_files WHERE store_id = $1 AND path = $2 AND digest = $3"
        )
        .bind(&prior.id)
        .bind(&path)
        .bind(expected_digest)
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        if count != 1 {
            return Err(DomainError::conflict("memory file changed before deletion"));
        }
        self.refresh_store(prior, store, now).await
    }

    async fn lock_store(
        &mut self,
        store_id: PublicId,
    ) -> DomainResult<(StoredResource, MemoryStore)> {
        let rec = self
            .get_for_update(STORE, &store_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("memory store not found"))?;
        let store: MemoryStore = serde_json::from_value(rec.payload.clone())
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if store.id != store_id
            || rec.org_id.as_deref() != Some(&store.org_id.encode())
            || rec.project_id.as_deref() != Some(&store.project_id.encode())
            || rec.name.as_deref() != Some(&store.name)
        {
            return Err(DomainError::internal("inconsistent memory store identity"));
        }
        Ok((rec, store))
    }

    async fn file_digest(&mut self, id: &str, path: &str) -> DomainResult<Option<String>> {
        on_connection!(self, |conn| sqlx::query_scalar(
            "SELECT digest FROM memory_files WHERE store_id = $1 AND path = $2"
        )
        .bind(id)
        .bind(path)
        .fetch_optional(conn)
        .await
        .map_err(db_error))
    }

    async fn check_new_path(&mut self, id: &str, path: &str) -> DomainResult<()> {
        // A path cannot be a directory and a file simultaneously.
        let conflict: bool = on_connection!(self, |conn| sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM memory_files WHERE store_id = $1 AND
              (substr(path, 1, length(CAST($2 AS TEXT)) + 1) = $2 || '/' OR
               substr($2, 1, length(path) + 1) = path || '/'))"
        )
        .bind(id)
        .bind(path)
        .fetch_one(conn)
        .await
        .map_err(db_error)?);
        if conflict {
            return Err(DomainError::new(
                ErrorCode::NotAFile,
                "memory file and directory paths overlap",
            ));
        }
        Ok(())
    }

    async fn refresh_store(
        &mut self,
        prior: StoredResource,
        mut store: MemoryStore,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        // Count on the database to repair stale legacy counts as well.
        store.file_count = on_connection!(self, |conn| sqlx::query_scalar(
            "SELECT COUNT(*) FROM memory_files WHERE store_id = $1"
        )
        .bind(&prior.id)
        .fetch_one(conn)
        .await
        .map_err(db_error)?);
        store.updated_at = store.updated_at.max(now);
        let mut next = prior.clone();
        next.updated_at = store.updated_at;
        next.payload =
            serde_json::to_value(store).map_err(|e| DomainError::internal(e.to_string()))?;
        if !self.replace_if_unchanged(Some(&prior), &next).await? {
            return Err(DomainError::conflict(
                "memory store changed during file update",
            ));
        }
        Ok(())
    }

    pub(super) async fn write_memory_file(
        &mut self,
        store_id: PublicId,
        path: &str,
        write: MemoryFileWrite<'_>,
        now: DateTime<Utc>,
    ) -> DomainResult<String> {
        let path = validate_memory_path(path)?;
        validate_memory_file_size(write.content.len())?;
        let (prior, store) = self.lock_store(store_id).await?;
        if let Some(name) = write.agent_mount
            && (store.name != name || store.agent_access != MemoryStoreAccess::ReadWrite)
        {
            return Err(DomainError::new(
                ErrorCode::FileReadOnly,
                "memory store mount is no longer writable",
            ));
        }
        let current = self.file_digest(&prior.id, &path).await?;
        let content = if write.append && current.is_some() {
            let mut bytes: Vec<u8> = on_connection!(self, |conn| sqlx::query_scalar(
                "SELECT content FROM memory_files WHERE store_id = $1 AND path = $2"
            )
            .bind(&prior.id)
            .bind(&path)
            .fetch_one(conn)
            .await
            .map_err(db_error)?);
            validate_memory_file_size(bytes.len().saturating_add(write.content.len()))?;
            bytes.extend_from_slice(&write.content);
            Bytes::from(bytes)
        } else {
            write.content
        };
        let digest = content_digest(&content);
        let expected = if write.append {
            write.expected_digest.or(current.as_deref())
        } else {
            write.expected_digest
        };
        if !write.force && !check_memory_write_cas(current.as_deref(), expected, &digest)? {
            return Ok(digest);
        }
        if current.is_none() {
            self.check_new_path(&prior.id, &path).await?;
        }
        on_connection!(self, |conn| {
            sqlx::query(
            "INSERT INTO memory_files (store_id, path, content, size_bytes, digest, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT(store_id, path) DO UPDATE SET content = excluded.content,
               size_bytes = excluded.size_bytes, digest = excluded.digest, updated_at = excluded.updated_at"
        ).bind(&prior.id).bind(&path).bind(content.as_ref()).bind(content.len() as i64)
         .bind(&digest).bind(fmt_ts(now)).execute(conn).await.map_err(db_error)?.rows_affected()
        });
        self.refresh_store(prior, store, now).await?;
        Ok(digest)
    }

    pub(super) async fn delete_store(
        &mut self,
        prior: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        if prior.kind != STORE
            || self.get_for_update(STORE, &prior.id).await?.as_ref() != Some(prior)
            || !self.mark_deleted(prior, now).await?
        {
            return Err(DomainError::conflict(
                "memory store changed before deletion",
            ));
        }
        self.purge_deleted(&prior.id).await
    }

    async fn purge_deleted(&mut self, id: &str) -> DomainResult<usize> {
        let count = on_connection!(self, |conn| {
            sqlx::query(
            "DELETE FROM memory_files WHERE store_id = $1 AND EXISTS(
             SELECT 1 FROM resources WHERE kind = 'memory_store' AND id = $1 AND deleted_at IS NOT NULL)"
        ).bind(id).execute(conn).await.map_err(db_error)?.rows_affected()
        });
        Ok(count as usize)
    }
}

#[async_trait]
impl MemoryFileStorePort for UnifiedSqlStore {
    async fn list_files(
        &self,
        store_id: PublicId,
        prefix: Option<&str>,
    ) -> DomainResult<Vec<(String, i64, String, DateTime<Utc>)>> {
        // Exact literal matching on both engines, including case, '%' and '_'.
        const LIST: &str = "SELECT path, size_bytes, digest, updated_at FROM memory_files
            WHERE store_id = $1 AND substr(path, 1, length(CAST($2 AS TEXT))) = $2
            ORDER BY path";
        let id = store_id.encode();
        let prefix = prefix.unwrap_or_default();
        let rows: Vec<(String, i64, String, String)> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_as(LIST)
                    .bind(&id)
                    .bind(prefix)
                    .fetch_all(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_as(LIST)
                    .bind(&id)
                    .bind(prefix)
                    .fetch_all(p)
                    .await
            }
        }
        .map_err(db_error)?;
        rows.into_iter()
            .map(|(path, size, digest, ts)| {
                Ok((
                    path,
                    size,
                    digest,
                    parse_dt_strict(&ts, "memory_files.updated_at")?,
                ))
            })
            .collect()
    }

    async fn read_file(
        &self,
        store_id: PublicId,
        path: &str,
    ) -> DomainResult<Option<(Bytes, String)>> {
        const READ: &str =
            "SELECT content, digest FROM memory_files WHERE store_id = $1 AND path = $2";
        let id = store_id.encode();
        let file: Option<(Vec<u8>, String)> = match &self.backend {
            SqlBackend::Sqlite(p) => {
                sqlx::query_as(READ)
                    .bind(&id)
                    .bind(path)
                    .fetch_optional(p)
                    .await
            }
            SqlBackend::Postgres(p) => {
                sqlx::query_as(READ)
                    .bind(&id)
                    .bind(path)
                    .fetch_optional(p)
                    .await
            }
        }
        .map_err(db_error)?;
        Ok(file.map(|(bytes, digest)| (Bytes::from(bytes), digest)))
    }

    async fn write_file_cas(
        &self,
        store_id: PublicId,
        path: &str,
        write: MemoryFileWrite<'_>,
        now: DateTime<Utc>,
    ) -> DomainResult<String> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        let digest = tx.write_memory_file(store_id, path, write, now).await?;
        tx.commit().await?;
        Ok(digest)
    }

    async fn delete_file_cas(
        &self,
        store_id: PublicId,
        path: &str,
        expected_digest: Option<&str>,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        let mut tx = WriteTx::begin(&self.backend).await?;
        tx.delete_memory_file(store_id, path, expected_digest, now)
            .await?;
        tx.commit().await
    }

    async fn purge_deleted_stores(&self) -> DomainResult<u64> {
        const PURGE: &str = "DELETE FROM memory_files WHERE store_id IN (
            SELECT id FROM resources WHERE kind='memory_store' AND deleted_at IS NOT NULL)";
        Ok(match &self.backend {
            SqlBackend::Sqlite(p) => sqlx::query(PURGE)
                .execute(p)
                .await
                .map_err(db_error)?
                .rows_affected(),
            SqlBackend::Postgres(p) => sqlx::query(PURGE)
                .execute(p)
                .await
                .map_err(db_error)?
                .rows_affected(),
        })
    }
}
