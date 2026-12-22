//! Keyset pagination for already tenant-filtered, ordered application lists.
//! Cursors carry the last sort key, so deleting an earlier row cannot skip a row.
use axum::Json;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_ports::storage::StoredResource;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(super) fn list_response(alias: &str, data: Vec<Value>, next: Option<String>) -> Json<Value> {
    Json(json!({"data": data, (alias): data, "next_cursor": next}))
}

pub(super) fn with_alias(alias: &str, mut value: Value) -> Json<Value> {
    value[alias] = value.clone();
    Json(value)
}

#[derive(Deserialize, Default)]
pub(super) struct Page {
    limit: Option<usize>,
    cursor: Option<String>,
    pub(super) name: Option<String>,
    pub(super) sort: Option<String>,
}

impl Page {
    // Flattening buffers query values as strings, losing Axum's numeric
    // parsing. Read limit directly on compound query types.
    pub(super) fn from_query(limit: Option<usize>, cursor: Option<String>) -> Self {
        Self {
            limit,
            cursor,
            ..Self::default()
        }
    }

    pub(super) fn validate_name(&self) -> DomainResult<()> {
        if self
            .name
            .as_deref()
            .is_some_and(|s| !(1..=200).contains(&s.chars().count()))
        {
            return Err(DomainError::validation(
                "name filter must contain 1 to 200 characters",
            ));
        }
        Ok(())
    }

    pub(super) fn matches_name(&self, name: &str) -> bool {
        self.name
            .as_deref()
            .is_none_or(|filter| name_matches(filter, name))
    }

    /// Apply the documented name filter and the six `ResourceListSort` orders.
    pub(super) fn take_resources<T>(
        &self,
        scope: &str,
        mut rows: Vec<T>,
        resource: impl Fn(&T) -> (&str, &StoredResource),
    ) -> DomainResult<(Vec<T>, Option<String>)> {
        self.validate_name()?;
        let sort = self.sort.as_deref().unwrap_or("-created_at");
        let field = sort.strip_prefix('-').unwrap_or(sort);
        if !matches!(field, "name" | "created_at" | "updated_at") {
            return Err(DomainError::validation("unknown sort order"));
        }
        rows.retain(|row| self.matches_name(resource(row).0));
        let time = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Nanos, true);
        self.take(
            scope,
            rows,
            |row| {
                let (name, resource) = resource(row);
                let order = match field {
                    "name" => name.to_lowercase(),
                    "updated_at" => time(resource.updated_at),
                    _ => time(resource.created_at),
                };
                (order, resource.id.clone())
            },
            sort.starts_with('-'),
        )
    }

    pub(super) fn take<T, K>(
        &self,
        scope: &str,
        rows: Vec<T>,
        key: impl Fn(&T) -> K,
        descending: bool,
    ) -> DomainResult<(Vec<T>, Option<String>)>
    where
        K: Ord + Serialize + DeserializeOwned,
    {
        let limit = self.limit.unwrap_or(50);
        if !(1..=100).contains(&limit) {
            return Err(DomainError::validation("limit must be in 1..=100"));
        }
        let invalid = || DomainError::validation("invalid cursor for this list");
        let encode_error = |e: serde_json::Error| DomainError::internal(e.to_string());
        // This is a query fingerprint, never an authorization token. Tenant
        // checks are always applied independently before selecting the page.
        let query = serde_json::to_vec(&(scope, &self.name, &self.sort, descending))
            .map_err(encode_error)?;
        let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(query));
        let after = if let Some(cursor) = &self.cursor {
            if cursor.len() > 1024 {
                return Err(invalid());
            }
            let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
            let (source, after): (String, K) =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if source != fingerprint {
                return Err(invalid());
            }
            Some(after)
        } else {
            None
        };
        let mut keyed: Vec<_> = rows
            .into_iter()
            .map(|row| (key(&row), row))
            .filter(|(k, _)| {
                after
                    .as_ref()
                    .is_none_or(|a| if descending { k < a } else { k > a })
            })
            .collect();
        keyed.sort_unstable_by(|a, b| {
            if descending {
                b.0.cmp(&a.0)
            } else {
                a.0.cmp(&b.0)
            }
        });
        let next = if keyed.len() > limit {
            let bytes =
                serde_json::to_vec(&(fingerprint, &keyed[limit - 1].0)).map_err(encode_error)?;
            Some(URL_SAFE_NO_PAD.encode(bytes))
        } else {
            None
        };
        Ok((
            keyed.into_iter().take(limit).map(|(_, row)| row).collect(),
            next,
        ))
    }
}

/// Case-insensitive glob over characters, including escaped wildcards. The
/// filter length is bounded and matching takes O(filter length * name length).
pub(super) fn name_matches(pattern: &str, name: &str) -> bool {
    let text: Vec<_> = name.to_lowercase().chars().collect();
    let mut matched = vec![false; text.len() + 1];
    matched[0] = true;
    let pattern = pattern.to_lowercase();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '*' {
            for i in 1..=text.len() {
                matched[i] |= matched[i - 1];
            }
        } else {
            let literal = if c == '\\' {
                chars.next().unwrap_or(c)
            } else {
                c
            };
            for i in (1..=text.len()).rev() {
                matched[i] = matched[i - 1] && (c == '?' || literal == text[i - 1]);
            }
            matched[0] = false;
        }
    }
    matched[text.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_cursor_survives_deletion_and_is_query_scoped() {
        for descending in [false, true] {
            let mut query = Page {
                limit: Some(2),
                ..Default::default()
            };
            let (first, next) = query
                .take("a", vec![3, 4, 1, 2], |v| *v, descending)
                .unwrap();
            query.cursor = next;
            let rest: Vec<_> = (1..=4).filter(|v| !first.contains(v)).collect();
            let (last, done) = query.take("a", rest, |v| *v, descending).unwrap();
            assert!(done.is_none());
            assert_eq!(last, if descending { vec![2, 1] } else { vec![3, 4] });
            assert!(query.take("b", vec![1], |v| *v, descending).is_err());
            assert!(query.take("a", vec![1], |v| *v, !descending).is_err());
        }
    }
    #[test]
    fn filter_handles_escaped_wildcards_and_unicode() {
        assert!(name_matches("n?m*", "Náme"));
        assert!(name_matches(r"a\*\?", "A*?"));
        assert!(!name_matches(r"a\*\?", "abc"));
        assert!(name_matches("a*b*c", "abc"));
        assert!(!name_matches("?x", "xxx"));
    }
}
