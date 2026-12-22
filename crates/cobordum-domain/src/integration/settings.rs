//! Shared checks for integration creation, settings replacement, and setup.
use super::{DomainError, DomainResult, IntegrationKind, Value, positive_id};
use serde_json::Map;
use std::collections::BTreeSet;

/// GitHub returns a name or an owner/name pair. Older local snapshots
/// may contain only an ID. Preserve that ID without inventing a name.
#[derive(Debug)]
pub struct GitHubRepository<'a> {
    pub id: i64,
    pub name: &'a str,
    pub full_name: Option<&'a str>,
}

impl<'a> GitHubRepository<'a> {
    pub fn from_snapshot(row: &'a Value) -> Option<Self> {
        let id = row.get("id")?.as_i64().filter(|n| *n > 0)?;
        let full_name = match row.get("full_name") {
            Some(full) => Some(full.as_str().map(str::trim).filter(|s| !s.is_empty())?),
            None => None,
        };
        let name = match (row.get("name"), full_name) {
            (Some(value), _) => value.as_str()?.trim(),
            (None, Some(full)) => full.rsplit('/').next()?.trim(),
            (None, None) => "",
        };
        if (row.get("name").is_some() || full_name.is_some()) && name.is_empty() {
            return None;
        }
        Some(Self {
            id,
            name,
            full_name,
        })
    }

    pub fn from_provider(row: &'a Value) -> Option<Self> {
        Self::from_snapshot(row).filter(|repo| !repo.name.is_empty())
    }
}

impl IntegrationKind {
    pub fn normalize_settings(self, settings: &mut Map<String, Value>) -> DomainResult<()> {
        if let Some(label) = settings.get_mut("provider_agent_display_name") {
            let display = label
                .as_str()
                .map(str::trim)
                .filter(|s| s.len() <= 512)
                .ok_or_else(|| DomainError::validation("invalid provider display name"))?;
            *label = Value::String(display.to_owned());
        }
        if let Some(key) = settings.get("public_key")
            && (self != Self::DiscordThread
                || !key
                    .as_str()
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())))
        {
            return Err(DomainError::validation("invalid Discord public key"));
        }
        if let Some(id) = settings.get("installation_id")
            && (self != Self::GithubPr
                || !(id.as_u64().is_some_and(|n| n > 0) || id.as_str().is_some_and(positive_id)))
        {
            return Err(DomainError::validation("invalid GitHub installation ID"));
        }
        if let Some(rows) = settings.get("repositories") {
            let rows = rows
                .as_array()
                .filter(|_| self == Self::GithubPr)
                .ok_or_else(|| DomainError::validation("expected a GitHub repository list"))?;
            let mut ids = BTreeSet::new();
            for row in rows {
                let repo = GitHubRepository::from_snapshot(row)
                    .ok_or_else(|| DomainError::validation("invalid GitHub repository"))?;
                if !ids.insert(repo.id) {
                    return Err(DomainError::validation("duplicate GitHub repository ID"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repository_snapshots_and_provider_pages_share_the_same_projection() {
        let named = json!({"id": 42,"full_name":"local/demo"});
        let name = |repo: Option<GitHubRepository<'_>>| repo.map(|r| r.name.to_owned());
        assert_eq!(
            name(GitHubRepository::from_provider(&named)).as_deref(),
            Some("demo")
        );
        assert_eq!(
            name(GitHubRepository::from_snapshot(&named)).as_deref(),
            Some("demo")
        );
        let unnamed = json!({"id":42});
        assert_eq!(
            name(GitHubRepository::from_snapshot(&unnamed)).as_deref(),
            Some("")
        );
        assert!(GitHubRepository::from_provider(&unnamed).is_none());
        for bad in [
            json!({"id":0}),
            json!({"id":-1}),
            json!({"id":42,"name":" "}),
            json!({"id":42,"full_name":"local/"}),
        ] {
            assert!(GitHubRepository::from_snapshot(&bad).is_none());
        }
    }
}
