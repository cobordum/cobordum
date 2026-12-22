//! The revision bytes, metadata and grants are one unit of persistence.
//! A deletion addresses only the exact live parent and its own children.

use super::fmt_ts;
use super::transactions::{WriteTx, db_error, on_connection};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::memory::content_digest;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_ports::storage::StoredResource;

fn archive_key(skill: PublicId, revision: PublicId) -> DomainResult<String> {
    if skill.kind() != IdKind::Skill || revision.kind() != IdKind::SkillRevision {
        return Err(DomainError::validation("invalid skill revision identity"));
    }
    Ok(format!("skills/{skill}/{revision}"))
}

impl WriteTx {
    pub(super) async fn read_archive(
        &mut self,
        skill: PublicId,
        revision: PublicId,
        expected_digest: &str,
    ) -> DomainResult<Bytes> {
        let key = archive_key(skill, revision)?;
        let content: Vec<u8> = on_connection!(self, |conn| sqlx::query_scalar(
            "SELECT content FROM blobs WHERE key = $1 AND digest = $2"
        )
        .bind(&key)
        .bind(expected_digest)
        .fetch_optional(conn)
        .await
        .map_err(db_error)?)
        .ok_or_else(|| DomainError::conflict("current skill archive missing or changed"))?;
        if content_digest(&content) != expected_digest {
            return Err(DomainError::conflict(
                "current skill archive digest mismatch",
            ));
        }
        Ok(content.into())
    }

    pub(super) async fn insert_archive(
        &mut self,
        skill: PublicId,
        revision: PublicId,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String> {
        let key = archive_key(skill, revision)?;
        self.insert_immutable_blob(key, content, created_at).await
    }

    pub(super) async fn insert_artifact(
        &mut self,
        artifact: PublicId,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String> {
        if artifact.kind() != IdKind::Artifact {
            return Err(DomainError::validation("invalid artifact identity"));
        }
        self.insert_immutable_blob(format!("artifacts/{artifact}"), content, created_at)
            .await
    }

    async fn insert_immutable_blob(
        &mut self,
        key: String,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String> {
        let digest = content_digest(&content);
        let count = on_connection!(self, |conn| sqlx::query(
            "INSERT INTO blobs (key, digest, content, created_at)
             VALUES ($1, $2, $3, $4) ON CONFLICT(key) DO NOTHING"
        )
        .bind(&key)
        .bind(&digest)
        .bind(content.as_ref())
        .bind(fmt_ts(created_at))
        .execute(conn)
        .await
        .map_err(db_error)?
        .rows_affected());
        if count != 1 {
            return Err(DomainError::conflict("immutable content already exists"));
        }
        Ok(digest)
    }

    pub(super) async fn erase_owned(&mut self, prior: &StoredResource) -> DomainResult<()> {
        let kind = match prior.kind.as_str() {
            "secret" => IdKind::Secret,
            "skill" => IdKind::Skill,
            _ => {
                return Err(DomainError::validation(
                    "only skills and secrets can be erased",
                ));
            }
        };
        PublicId::parse(kind, &prior.id)?;
        let org = prior
            .org_id
            .as_deref()
            .ok_or_else(|| DomainError::validation("missing organization"))?;
        if self.get_for_update(&prior.kind, &prior.id).await?.as_ref() != Some(prior) {
            return Err(DomainError::conflict("resource changed before deletion"));
        }
        if kind == IdKind::Skill {
            // Use an exact prefix. Public IDs contain '_', a wildcard in SQL LIKE.
            let prefix = format!("skills/{}/", prior.id);
            on_connection!(self, |conn| sqlx::query(
                "DELETE FROM blobs WHERE substr(key, 1, length(CAST($1 AS TEXT))) = $1"
            )
            .bind(&prefix)
            .execute(conn)
            .await
            .map_err(db_error)?
            .rows_affected());
        }
        let children = if kind == IdKind::Skill {
            "DELETE FROM resources WHERE kind = 'skill_grant' AND org_id = $1 AND parent_id = $2"
        } else {
            "DELETE FROM resources WHERE kind IN ('secret_grant', 'secret_version')
              AND org_id = $1 AND parent_id = $2"
        };
        on_connection!(self, |conn| sqlx::query(children)
            .bind(org)
            .bind(&prior.id)
            .execute(conn)
            .await
            .map_err(db_error)?
            .rows_affected());
        let count = on_connection!(self, |conn| {
            sqlx::query(
            "DELETE FROM resources WHERE kind = $1 AND org_id = $2 AND id = $3 AND deleted_at IS NULL"
        ).bind(&prior.kind).bind(org).bind(&prior.id).execute(conn).await.map_err(db_error)?.rows_affected()
        });
        if count != 1 {
            return Err(DomainError::conflict("resource changed before deletion"));
        }
        Ok(())
    }
}
