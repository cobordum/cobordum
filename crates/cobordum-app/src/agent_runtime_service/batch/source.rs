//! Apply edits to the submitted source, never to the expanded implicit tools.
//! Unaffected YAML entries retain their original bytes for ordinary block
//! mappings. Always reparse a splice before trusting it.
use super::*;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Edit {
    Set {
        path: String,
        value: Value,
    },
    Remove {
        path: String,
    },
    AddItem {
        path: String,
        value: Value,
    },
    RemoveItem {
        path: String,
        value: Value,
    },
    ReplaceText {
        path: String,
        find: String,
        replace: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ResultKind {
    Applied,
    Unchanged,
    TextNotFound,
    PathNotFound,
    NotApplied,
}

pub(super) struct Operation<'a> {
    edit: &'a Edit,
    keys: Vec<String>,
}

impl Edit {
    pub(super) fn operation(&self) -> DomainResult<Operation<'_>> {
        let path = match self {
            Self::Set { path, .. }
            | Self::Remove { path }
            | Self::AddItem { path, .. }
            | Self::RemoveItem { path, .. } => path,
            Self::ReplaceText { path, find, .. } => {
                if find.is_empty() {
                    return Err(DomainError::validation("replace_text find cannot be empty"));
                }
                path
            }
        };
        let invalid =
            || DomainError::validation("expected a valid JSON Pointer of 2 to 1024 characters");
        if !(2..=1024).contains(&path.chars().count()) {
            return Err(invalid());
        }
        let mut keys = Vec::new();
        for token in path.strip_prefix('/').ok_or_else(invalid)?.split('/') {
            let mut key = String::new();
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                key.push(if c == '~' {
                    match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => return Err(invalid()),
                    }
                } else {
                    c
                });
            }
            keys.push(key);
        }
        Ok(Operation { edit: self, keys })
    }
}

fn index(key: &str) -> Option<usize> {
    if key.starts_with('+') || (key.starts_with('0') && key != "0") {
        return None;
    }
    key.parse().ok()
}

fn child<'a>(parent: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    match parent {
        Value::Object(object) => object.get_mut(key),
        Value::Array(values) => values.get_mut(index(key)?),
        _ => None,
    }
}

fn replace(original: &mut Value, value: &Value) -> ResultKind {
    if original == value {
        return ResultKind::Unchanged;
    }
    *original = value.clone();
    ResultKind::Applied
}

impl Operation<'_> {
    fn apply(&self, source: &mut Value, remaining: &mut usize) -> DomainResult<ResultKind> {
        use ResultKind::*;
        let Some((leaf, parents)) = self.keys.split_last() else {
            return Ok(PathNotFound);
        };
        if let [section] = parents
            && source[section].is_null()
            && matches!(self.edit, Edit::Set { .. })
            && !matches!(
                section.as_str(),
                "skills" | "memory_stores" | "machine_sources"
            )
        {
            source[section] = json!({});
        }
        let mut parent = source;
        for key in parents {
            let Some(next) = child(parent, key) else {
                return Ok(PathNotFound);
            };
            parent = next;
        }
        Ok(match self.edit {
            Edit::Set { value, .. } => match parent {
                Value::Object(object) => {
                    if let Some(current) = object.get_mut(leaf) {
                        replace(current, value)
                    } else {
                        object.insert(leaf.clone(), value.clone());
                        Applied
                    }
                }
                Value::Array(_) => {
                    child(parent, leaf).map_or(PathNotFound, |current| replace(current, value))
                }
                _ => PathNotFound,
            },
            Edit::Remove { .. } => match parent {
                Value::Object(object) => {
                    if object.remove(leaf).is_some() {
                        Applied
                    } else {
                        Unchanged
                    }
                }
                Value::Array(values) => {
                    if let Some(i) = index(leaf).filter(|i| *i < values.len()) {
                        values.remove(i);
                        Applied
                    } else {
                        PathNotFound
                    }
                }
                _ => PathNotFound,
            },
            Edit::AddItem { value, .. } => {
                if parents.is_empty() && parent[leaf].is_null() {
                    parent[leaf] = json!([]);
                }
                match child(parent, leaf).and_then(Value::as_array_mut) {
                    Some(items) if items.contains(value) => Unchanged,
                    Some(items) => {
                        items.push(value.clone());
                        Applied
                    }
                    None => PathNotFound,
                }
            }
            Edit::RemoveItem { value, .. } => {
                if parents.is_empty() && parent[leaf].is_null() {
                    return Ok(Unchanged);
                }
                let Some(values) = child(parent, leaf).and_then(Value::as_array_mut) else {
                    return Ok(PathNotFound);
                };
                let old = values.len();
                values.retain(|v| v != value);
                if old == values.len() {
                    Unchanged
                } else {
                    Applied
                }
            }
            Edit::ReplaceText { find, replace, .. } => {
                let Some(Value::String(text)) = child(parent, leaf) else {
                    return Ok(PathNotFound);
                };
                let count = text.matches(find).count();
                if count == 0 {
                    return Ok(TextNotFound);
                }
                if find == replace {
                    return Ok(Unchanged);
                }
                // Bound expansion *before* allocating. Successive replace_text
                // operations can otherwise grow exponentially from tiny inputs.
                let extra = replace
                    .len()
                    .saturating_sub(find.len())
                    .saturating_mul(count);
                *remaining = remaining.checked_sub(extra).ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::RequestTooLarge,
                        "edited text exceeds the config size limit",
                    )
                })?;
                *text = text.replace(find, replace);
                Applied
            }
        })
    }
}

/// For block mappings, replace only changed top-level entries. Preserve
/// leading comments on the next entry and the surrounding document markers.
fn splice_yaml(text: &str, before: &Value, after: &Value) -> Option<String> {
    let original = before.as_object()?;
    let edited = after.as_object()?;
    let lines: Vec<_> = text.split_inclusive('\n').collect();
    let mut entries = Vec::new();
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate() {
        if line.trim_end() == "..." {
            end = i;
            break;
        }
        if line.starts_with(char::is_whitespace) || line.starts_with(['#', '-']) {
            continue;
        }
        let (key, _) = line.split_once(':')?;
        if !original.contains_key(key) {
            return None;
        }
        entries.push((i, key));
    }
    if entries.len() != original.len() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (n, &(line, key)) in entries.iter().enumerate() {
        if edited.get(key) == original.get(key) {
            continue;
        }
        let mut stop = entries.get(n + 1).map_or(end, |&(i, _)| i);
        while stop > line + 1
            && (lines[stop - 1].trim().is_empty() || lines[stop - 1].starts_with('#'))
        {
            stop -= 1;
        }
        out.extend(lines[start..line].iter().copied());
        if let Some(value) = edited.get(key) {
            out.push_str(&serde_yaml::to_string(&json!({key:value})).ok()?);
        }
        start = stop;
    }
    out.extend(lines[start..end].iter().copied());
    for (key, value) in edited.iter().filter(|(k, _)| !original.contains_key(*k)) {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&serde_yaml::to_string(&json!({key:value})).ok()?);
    }
    out.extend(lines[end..].iter().copied());
    (serde_yaml::from_str::<Value>(&out).ok()?.eq(after)).then_some(out)
}

pub(super) fn apply(
    cfg: &AgentConfigRecord,
    operations: &[Operation<'_>],
) -> DomainResult<(Option<ConfigSource>, Vec<ResultKind>)> {
    let before: Value =
        match cfg.source_format {
            ConfigSourceFormat::Yaml => serde_yaml::from_str(&cfg.source)
                .map_err(|e| DomainError::validation(e.to_string()))?,
            ConfigSourceFormat::Json => serde_json::from_str(&cfg.source)
                .map_err(|e| DomainError::validation(e.to_string()))?,
        };
    if !before.is_object() {
        return Err(DomainError::validation("config source must be a mapping"));
    }
    let mut after = before.clone();
    let mut remaining = 2 * 1024 * 1024;
    let results = operations
        .iter()
        .map(|op| op.apply(&mut after, &mut remaining))
        .collect::<DomainResult<_>>()?;
    let source = if before == after {
        None
    } else if cfg.source_format == ConfigSourceFormat::Yaml
        && let Some(source) = splice_yaml(&cfg.source, &before, &after)
    {
        Some(ConfigSource {
            source,
            source_format: cfg.source_format,
        })
    } else {
        Some(ConfigSource::from_definition(&after, cfg.source_format)?)
    };
    Ok((source, results))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_keys_arrays_and_null_sections_follow_the_source() {
        let mut value = json!({"tools":null,"list":[1,2,1],"text":"one one"});
        let mut budget = 8;
        let edits: Vec<Edit> = serde_json::from_value(json!([
            {"type":"set","path":"/tools/a~1b~0c","value":null},
            {"type":"add_item","path":"/list","value":1},
            {"type":"remove_item","path":"/list","value":1},
            {"type":"replace_text","path":"/text","find":"one","replace":"two"},
            {"type":"remove","path":"/list/00"}
        ]))
        .unwrap();
        let statuses = edits
            .iter()
            .map(|e| {
                e.operation()
                    .unwrap()
                    .apply(&mut value, &mut budget)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            statuses,
            [
                ResultKind::Applied,
                ResultKind::Unchanged,
                ResultKind::Applied,
                ResultKind::Applied,
                ResultKind::PathNotFound
            ]
        );
        assert_eq!(
            value,
            json!({"tools":{"a/b~c":null},"list":[2],"text":"two two"})
        );
        let expansion = Edit::ReplaceText {
            path: "/text".into(),
            find: "two".into(),
            replace: "too large".into(),
        };
        assert!(
            expansion
                .operation()
                .unwrap()
                .apply(&mut value, &mut budget)
                .is_err()
        );
        assert_eq!(value["text"], "two two");
        assert!(
            Edit::Remove {
                path: "/a~2".into()
            }
            .operation()
            .is_err()
        );
    }
    #[test]
    fn yaml_splice_verifies_multiline_entries_and_preserves_comments() {
        let text = "---\n# preamble\ninstruction: |\n  hello\n# my model\nmodel: {name: demo} # retained\n...\n";
        let initial: Value = serde_yaml::from_str(text).unwrap();
        let mut next = initial.clone();
        next["instruction"] = json!("changed");
        next["tools"] = json!({"read":{}});
        let edited = splice_yaml(text, &initial, &next).unwrap();
        assert!(edited.starts_with("---\n# preamble\n"));
        assert!(edited.contains("# my model\nmodel: {name: demo} # retained\n"));
        assert_eq!(serde_yaml::from_str::<Value>(&edited).unwrap(), next);
    }
}
