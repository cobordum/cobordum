use crate::error::{DomainError, DomainResult, ErrorCode};
use crate::public_id::PublicId;
use crate::secret::SecretOwnerKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_SKILL_ARCHIVE_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_SKILL_EXTRACTED_BYTES: usize = 100 * 1024 * 1024;
pub const MAX_SKILL_ENTRIES: usize = 1_000;
pub const MAX_SKILL_PATH_BYTES: usize = 4_096;
pub const MAX_SKILL_MD_BYTES: usize = 256 * 1024;
pub const SKILL_DOWNLOAD_TOKEN_TTL_SECONDS: i64 = 300;

/// Earlier revisions contained just SKILL.md and stored its path as a string.
/// Keep these rows readable without rewriting their immutable archive bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SkillFile {
    File { path: String, size: u64 },
    LegacyPath(String),
}

impl SkillFile {
    pub fn path(&self) -> &str {
        match self {
            Self::File { path, .. } | Self::LegacyPath(path) => path,
        }
    }

    pub fn size(&self, skill_md: &str) -> u64 {
        match self {
            Self::File { size, .. } => *size,
            Self::LegacyPath(_) => skill_md.len() as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skill {
    pub id: PublicId,
    pub org_id: PublicId,
    pub name: String,
    pub description: String,
    pub owner_kind: SecretOwnerKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_project_id: Option<PublicId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<PublicId>,
    pub current_revision_id: PublicId,
    pub current_revision_number: i32,
    pub archive_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skill_md: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<SkillFile>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Skill {
    /// Preserve the original file-name list in tool output and legacy HTTP responses.
    pub fn file_paths(&self) -> Vec<&str> {
        self.files.iter().map(SkillFile::path).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillGrant {
    pub id: PublicId,
    pub org_id: PublicId,
    pub skill_id: PublicId,
    pub project_id: PublicId,
    pub created_at: DateTime<Utc>,
}

/// Validates Cobordum kebab-case resource name: `^[a-z0-9]+(?:-[a-z0-9]+)*$`, 1..=64 chars.
pub fn validate_kebab_name(name: &str) -> DomainResult<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(DomainError::validation(
            "name must be between 1 and 64 characters",
        ));
    }
    if name.starts_with('-') || name.ends_with('-') || name.contains("--") {
        return Err(DomainError::validation(
            "name must be lowercase kebab-case matching ^[a-z0-9]+(?:-[a-z0-9]+)*$",
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(DomainError::validation(
            "name must contain only lowercase ASCII letters, digits, and hyphens",
        ));
    }
    Ok(())
}

pub fn validate_skill_md_size(size: usize) -> DomainResult<()> {
    if size > MAX_SKILL_MD_BYTES {
        return Err(DomainError::new(
            ErrorCode::RequestTooLarge,
            "SKILL.md exceeds 256 KiB limit",
        ));
    }
    Ok(())
}

/// Extracts `name` and `description` from SKILL.md YAML frontmatter.
pub fn parse_skill_frontmatter(skill_md: &str) -> DomainResult<(String, String)> {
    validate_skill_md_size(skill_md.len())?;
    let trimmed = skill_md.trim_start();
    let rest = trimmed
        .strip_prefix("---\n")
        .or_else(|| trimmed.strip_prefix("---\r\n"))
        .ok_or_else(|| {
            DomainError::validation("SKILL.md must begin with YAML frontmatter (---)")
        })?;
    // A delimiter occupies a complete line. A prefix like "---suffix"
    // cannot terminate the document or hide invalid YAML below it.
    let end: usize = rest
        .split_inclusive('\n')
        .take_while(|line| line.trim_end() != "---")
        .map(str::len)
        .sum();
    if end == rest.len() {
        return Err(DomainError::validation(
            "SKILL.md frontmatter missing closing ---",
        ));
    }
    let yaml_block = &rest[..end];

    #[derive(Deserialize)]
    struct Frontmatter {
        name: String,
        #[serde(default)]
        description: String,
    }
    let fm: Frontmatter = serde_yaml::from_str(yaml_block)
        .map_err(|e| DomainError::validation(format!("invalid SKILL.md frontmatter: {e}")))?;
    validate_kebab_name(&fm.name)?;
    if fm.description.chars().count() > 1024 {
        return Err(DomainError::validation(
            "SKILL.md description exceeds 1024 characters",
        ));
    }
    Ok((fm.name, fm.description))
}

#[cfg(test)]
mod tests {
    use super::parse_skill_frontmatter;

    #[test]
    fn skill_delimiters_require_a_complete_line() {
        for line in ["---suffix", "----", "---#not-a-delimiter", " ---"] {
            assert!(parse_skill_frontmatter(&format!("---\nname: valid\n{line}\n")).is_err());
        }
        for md in [
            "---\nname: valid\n---",
            "---\r\nname: valid\r\n---\r\nbody",
            "---\nname: valid\n---  \nbody",
        ] {
            assert_eq!(parse_skill_frontmatter(md).unwrap().0, "valid");
        }
    }
}
