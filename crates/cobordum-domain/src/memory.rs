use crate::agent_config::MemoryStoreAccess;
use crate::error::{DomainError, DomainResult, ErrorCode};
use crate::public_id::PublicId;
use crate::skill::validate_kebab_name;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_MEMORY_FILE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_MEMORY_PATH_BYTES: usize = 1024;
pub const MAX_MEMORY_PATH_SEGMENTS: usize = 5; // max 4 nested directories + filename

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStore {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub name: String,
    pub description: String,
    pub agent_access: MemoryStoreAccess,
    pub file_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryFileEntry {
    pub path: String,
    pub size_bytes: i64,
    pub digest: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MemoryDirectoryEntry {
    File {
        path: String,
        size_bytes: i64,
        modified_at: DateTime<Utc>,
    },
    Directory {
        path: String,
        modified_at: DateTime<Utc>,
    },
}

/// Materialize only direct children. A virtual directory is as recent as
/// its most recently modified descendant. Paths remain store-relative.
pub fn memory_directory(files: &[MemoryFileEntry], prefix: &str) -> Vec<MemoryDirectoryEntry> {
    use MemoryDirectoryEntry::{Directory, File};
    let mut entries = std::collections::BTreeMap::new();
    for file in files {
        let Some(child) = file.path.strip_prefix(prefix) else {
            continue;
        };
        if let Some((name, _)) = child.split_once('/') {
            let entry = entries.entry(name).or_insert_with(|| Directory {
                path: format!("{prefix}{name}"),
                modified_at: file.updated_at,
            });
            if let Directory { modified_at, .. } = entry {
                *modified_at = (*modified_at).max(file.updated_at);
            }
        } else {
            entries.insert(
                child,
                File {
                    path: file.path.clone(),
                    size_bytes: file.size_bytes,
                    modified_at: file.updated_at,
                },
            );
        }
    }
    entries.into_values().collect()
}

pub fn validate_memory_store_name(name: &str) -> DomainResult<()> {
    validate_kebab_name(name)
}

/// Exact Cobordum virtual memory path validation:
/// 1..=1024 UTF-8 bytes, max 5 segments (4 nested dirs), each component 1..=255 bytes,
/// no empty / `.` / `..`, no `\`, `*`, `?`, or Unicode control chars.
pub fn validate_memory_path(raw: &str) -> DomainResult<String> {
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > MAX_MEMORY_PATH_BYTES {
        return Err(DomainError::validation(
            "memory path must be between 1 and 1024 UTF-8 bytes",
        ));
    }
    if trimmed.contains('\\')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.chars().any(char::is_control)
    {
        return Err(DomainError::validation(
            "memory path contains forbidden characters",
        ));
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() > MAX_MEMORY_PATH_SEGMENTS {
        return Err(DomainError::validation(
            "memory path exceeds maximum nesting depth of 4 directories",
        ));
    }
    for seg in &segments {
        if seg.is_empty() || seg.len() > 255 || *seg == "." || *seg == ".." {
            return Err(DomainError::validation(format!(
                "invalid memory path segment '{seg}'"
            )));
        }
    }
    Ok(segments.join("/"))
}

pub fn content_digest(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("sha256:{}", hex::encode(h.finalize()))
}

pub fn validate_memory_file_size(size: usize) -> DomainResult<()> {
    if size > MAX_MEMORY_FILE_BYTES {
        return Err(DomainError::new(
            ErrorCode::RequestTooLarge,
            "memory file exceeds 10 MiB limit",
        ));
    }
    Ok(())
}

pub fn check_memory_delete_cas(
    existing_digest: Option<&str>,
    expected_digest: Option<&str>,
) -> DomainResult<()> {
    let current = existing_digest
        .ok_or_else(|| DomainError::new(ErrorCode::PathNotFound, "memory file not found"))?;
    if expected_digest != Some(current) {
        return Err(DomainError::new(
            ErrorCode::FileContentConflict,
            "expected_digest mismatch when deleting memory file",
        )
        .with_digest(current));
    }
    Ok(())
}

/// Validates Cobordum's strict optimistic concurrency (CAS) rules for memory file writes.
pub fn check_memory_write_cas(
    existing_digest: Option<&str>,
    expected_digest: Option<&str>,
    new_digest: &str,
) -> DomainResult<bool> {
    match existing_digest {
        None => {
            if expected_digest.is_some() {
                return Err(DomainError::new(
                    ErrorCode::FileContentConflict,
                    "expected_digest must be omitted when creating a new file",
                ));
            }
            Ok(true)
        }
        Some(current) => {
            if current == new_digest {
                // Idempotent no-op when content is unchanged
                return Ok(false);
            }
            match expected_digest {
                None => Err(DomainError::new(
                    ErrorCode::ExpectedDigestRequired,
                    "expected_digest is required when overwriting an existing file",
                )
                .with_digest(current)),
                Some(exp) if exp != current => Err(DomainError::new(
                    ErrorCode::FileContentConflict,
                    "file content has changed since last read",
                )
                .with_digest(current)),
                Some(_) => Ok(true),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_path_and_cas_rules() {
        assert_eq!(
            validate_memory_path("/a/b/c/d/file.md").unwrap(),
            "a/b/c/d/file.md"
        );
        assert!(validate_memory_path("a/b/c/d/e/too-deep.md").is_err());
        assert!(validate_memory_path("../escape.txt").is_err());
        assert!(check_memory_write_cas(None, Some("sha256:abc"), "sha256:def").is_err());
        assert!(check_memory_write_cas(Some("sha256:abc"), None, "sha256:def").is_err());
        assert!(!check_memory_write_cas(Some("sha256:abc"), None, "sha256:abc").unwrap());
        assert!(
            check_memory_write_cas(Some("sha256:abc"), Some("sha256:abc"), "sha256:def").unwrap()
        );
    }
}
