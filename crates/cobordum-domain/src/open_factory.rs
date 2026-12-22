//! Pure Hexagonal domain model, compiler, validator, and runtime evaluators for the
//! Open Factory Spec (OFS v0.2.0).
//!
//! Strict Dependency Rule: this module has ZERO async, HTTP, SQL, environment, or
//! filesystem dependencies. All functions are 100% pure, deterministic, and side-effect
//! free, mirroring Cobordum's formal Z3 verification invariants (`formal/proof_09_open_factory.smt2`).

use crate::error::{DomainError, DomainResult};
use regex::Regex;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::rc::Rc;
use std::sync::OnceLock;

mod execution_inputs;
mod gate_outputs;
pub use gate_outputs::{GateAnswer, GateOutputs};
mod gate_predicates;
pub use gate_predicates::evaluate_gate_predicate;
mod worker_tools;
use execution_inputs::ExecutionInputs;

/// Open Factory Spec version supported by this compiler.
pub const OFS_SCHEMA_VERSION: &str = "0.2.0";

/// Maximum number of files permitted in a single `OpenFactoryBundle`.
pub const MAX_OFS_BUNDLE_FILES: usize = 512;

/// Maximum byte size of any single file in an `OpenFactoryBundle` (2 MiB).
pub const MAX_OFS_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of imported shared sources permitted across a bundle tree.
pub const MAX_IMPORTED_SOURCES: usize = 32;

/// Cumulative maximum number of files across root bundle and all imported sources.
pub const MAX_OFS_BUNDLE_TOTAL_FILES: usize = 2_048;

/// Cumulative maximum byte size across root bundle and all imported sources (16 MiB).
pub const MAX_OFS_BUNDLE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized size of the workers, stages, runners, automations and scorers in one
/// compiled factory (64 MiB). Each of them gets its own copy of the skills, prompts and defaults
/// it inherits, so the input limits alone do not bound the result.
pub const MAX_OFS_COMPILED_BYTES: usize = 64 * 1024 * 1024;

/// Text that YAML aliases may add to one document beyond its own size (1 MiB).
pub const MAX_YAML_ALIAS_BYTES: usize = 1024 * 1024;

/// Hard upper bound on YAML AST nodes per document (Billion-Laughs alias-bomb guard).
pub const MAX_YAML_NODES: usize = 50_000;

/// Hard upper bound on YAML nesting depth per document.
pub const MAX_YAML_DEPTH: usize = 64;

/// Default maximum stage transitions permitted in a single blueprint run.
pub const DEFAULT_MAX_STAGE_TRANSITIONS: u32 = 32;

/// Hard upper bound on stage transitions permitted in a single blueprint run.
pub const MAX_STAGE_TRANSITIONS_CAP: u32 = 128;

/// Hard upper bound on nested scope depth in a blueprint graph.
pub const MAX_BLUEPRINT_SCOPE_DEPTH: usize = 8;

/// Hard upper bound on transitive `extends` chain length.
pub const MAX_EXTENDS_DEPTH: usize = 16;

/// Runtime hook formats supported by Cobordum's hook enforcement engine.
pub const SUPPORTED_HOOK_FORMATS: &[&str] = &["cobordum", "cursor"];

/// Credential-bearing HTTP headers forbidden for webhook `deliveryIdHeader` (lowercase).
pub const CREDENTIAL_BEARING_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-cobordum-machine-token",
    "x-cobordum-csrf",
    "x-hub-signature",
    "x-hub-signature-256",
    "x-webhook-token",
    "x-webhook-secret",
    "x-access-token",
    "x-csrf-token",
];

// =============================================================================
// 1. Input Bundle & Path Validation
// =============================================================================

/// Pure in-memory representation of a Factory directory tree and optional pre-loaded
/// shared-source bundles for hermetic / offline compilation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenFactoryBundle {
    /// Normalized POSIX relative paths -> UTF-8 file contents.
    pub files: BTreeMap<String, String>,
    /// Optional map from import `<alias>` to a loaded shared-source bundle.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub imported_sources: BTreeMap<String, OpenFactoryBundle>,
}

impl OpenFactoryBundle {
    /// Creates an empty bundle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a file into the bundle (builder-style).
    pub fn with_file(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(path.into(), content.into());
        self
    }

    /// Attaches a pre-loaded shared-source bundle for an import alias (builder-style).
    pub fn with_imported_source(
        mut self,
        alias: impl Into<String>,
        source: OpenFactoryBundle,
    ) -> Self {
        self.imported_sources.insert(alias.into(), source);
        self
    }
}

/// Validates a normalized relative POSIX path inside an OFS bundle.
/// Rejects empty paths, leading/trailing `/`, `\`, `:`, `.` or `..` segments, empty segments,
/// NUL bytes, and ASCII control characters.
pub fn validate_relative_posix_path(path: &str) -> DomainResult<&str> {
    if path.is_empty() {
        return Err(DomainError::validation("bundle file path cannot be empty"));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(DomainError::validation(format!(
            "bundle path '{path}' must be relative without leading or trailing '/'"
        )));
    }
    if path.contains('\\') || path.contains(':') {
        return Err(DomainError::validation(format!(
            "bundle path '{path}' must not contain '\\\\' or ':'"
        )));
    }
    if path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(DomainError::validation(format!(
            "bundle path '{path}' contains NUL or control characters"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(DomainError::validation(format!(
                "bundle path '{path}' contains invalid segment '{segment}'"
            )));
        }
    }
    Ok(path)
}

#[derive(Debug, Default)]
struct BundleValidationBudget {
    total_files: usize,
    total_bytes: usize,
    total_imported_sources: usize,
}

fn validate_bundle_recursive(
    bundle: &OpenFactoryBundle,
    context: &str,
    depth: usize,
    budget: &mut BundleValidationBudget,
) -> DomainResult<()> {
    if depth > MAX_EXTENDS_DEPTH {
        return Err(DomainError::validation(format!(
            "{context}: imported_sources nesting depth exceeds {MAX_EXTENDS_DEPTH}"
        )));
    }
    if bundle.files.len() > MAX_OFS_BUNDLE_FILES {
        return Err(DomainError::validation(format!(
            "{context}: bundle contains {} files, exceeding maximum of {MAX_OFS_BUNDLE_FILES}",
            bundle.files.len()
        )));
    }
    budget.total_files = budget.total_files.saturating_add(bundle.files.len());
    if budget.total_files > MAX_OFS_BUNDLE_TOTAL_FILES {
        return Err(DomainError::validation(format!(
            "{context}: cumulative bundle file count {} exceeds maximum of {MAX_OFS_BUNDLE_TOTAL_FILES}",
            budget.total_files
        )));
    }
    for (path, content) in &bundle.files {
        validate_relative_posix_path(path)
            .map_err(|e| DomainError::validation(format!("{context}: {}", e.message)))?;
        if content.len() > MAX_OFS_FILE_BYTES {
            return Err(DomainError::validation(format!(
                "{context}: file '{path}' size {} bytes exceeds maximum of {MAX_OFS_FILE_BYTES} bytes",
                content.len()
            )));
        }
        budget.total_bytes = budget.total_bytes.saturating_add(content.len());
        if budget.total_bytes > MAX_OFS_BUNDLE_TOTAL_BYTES {
            return Err(DomainError::validation(format!(
                "{context}: cumulative bundle size {} bytes exceeds maximum of {MAX_OFS_BUNDLE_TOTAL_BYTES} bytes",
                budget.total_bytes
            )));
        }
    }
    budget.total_imported_sources = budget
        .total_imported_sources
        .saturating_add(bundle.imported_sources.len());
    if budget.total_imported_sources > MAX_IMPORTED_SOURCES {
        return Err(DomainError::validation(format!(
            "{context}: total imported_sources count {} exceeds maximum of {MAX_IMPORTED_SOURCES}",
            budget.total_imported_sources
        )));
    }
    for (alias, sub) in &bundle.imported_sources {
        validate_bundle_recursive(
            sub,
            &format!("{context}.imported_sources[{alias}]"),
            depth + 1,
            budget,
        )?;
    }
    Ok(())
}

// =============================================================================
// 2. Strict Ordered YAML Parser (Duplicate-Key & Alias-Bomb Guard) & Frontmatter
// =============================================================================

/// Order-preserving YAML AST produced by the strict budgeted parser.
#[derive(Debug, Clone)]
enum OrderedYaml {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Seq(Vec<OrderedYaml>),
    Map(Vec<(String, OrderedYaml)>),
}

impl OrderedYaml {
    fn as_map(&self) -> Option<&[(String, OrderedYaml)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    fn map_get(&self, key: &str) -> Option<&OrderedYaml> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Seq(_) => "array",
            Self::Map(_) => "object",
        }
    }

    fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Number(n) => serde_json::Value::Number(n.clone()),
            Self::String(s) => serde_json::Value::String(s.clone()),
            Self::Seq(items) => serde_json::Value::Array(items.iter().map(Self::to_json).collect()),
            Self::Map(entries) => {
                let mut m = serde_json::Map::with_capacity(entries.len());
                for (k, v) in entries {
                    m.insert(k.clone(), v.to_json());
                }
                serde_json::Value::Object(m)
            }
        }
    }

    fn to_json_map(&self) -> Option<serde_json::Map<String, serde_json::Value>> {
        match self.to_json() {
            serde_json::Value::Object(m) => Some(m),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct YamlParseBudget {
    nodes: usize,
    text_bytes: usize,
}

impl YamlParseBudget {
    fn consume_node<E: de::Error>(&mut self) -> Result<(), E> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_YAML_NODES {
            return Err(de::Error::custom(format!(
                "YAML document exceeds maximum node limit of {MAX_YAML_NODES} (possible alias bomb)"
            )));
        }
        Ok(())
    }

    /// An alias to one long string costs a single node each time.
    fn consume_text<E: de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.text_bytes = self.text_bytes.checked_sub(len).ok_or_else(|| {
            de::Error::custom(format!(
                "YAML aliases add more than {MAX_YAML_ALIAS_BYTES} bytes of text to the document"
            ))
        })?;
        Ok(())
    }
}

struct BudgetedYamlSeed<'a> {
    budget: &'a mut YamlParseBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BudgetedYamlSeed<'_> {
    type Value = OrderedYaml;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_YAML_DEPTH {
            return Err(de::Error::custom(format!(
                "YAML document exceeds maximum nesting depth of {MAX_YAML_DEPTH}"
            )));
        }
        self.budget.consume_node()?;
        deserializer.deserialize_any(StrictOrderedYamlVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct StrictOrderedYamlVisitor<'a> {
    budget: &'a mut YamlParseBudget,
    depth: usize,
}

impl<'de> Visitor<'de> for StrictOrderedYamlVisitor<'_> {
    type Value = OrderedYaml;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid YAML value with unique string mapping keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(OrderedYaml::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(OrderedYaml::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(OrderedYaml::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let num = serde_json::Number::from_f64(v).ok_or_else(|| {
            de::Error::custom(format!(
                "non-finite floating-point value '{v}' is not allowed"
            ))
        })?;
        Ok(OrderedYaml::Number(num))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.consume_text(v.len())?;
        Ok(OrderedYaml::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.consume_text(v.len())?;
        Ok(OrderedYaml::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(OrderedYaml::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(OrderedYaml::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        BudgetedYamlSeed {
            budget: self.budget,
            depth: self.depth,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(BudgetedYamlSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(OrderedYaml::Seq(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries = Vec::new();
        let mut seen_keys = BTreeSet::new();
        while let Some(key_val) = map.next_key_seed(BudgetedYamlSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            let key = match key_val {
                OrderedYaml::String(s) => s,
                other => {
                    return Err(de::Error::custom(format!(
                        "YAML mapping key must be a string, got {}",
                        other.type_name()
                    )));
                }
            };
            if !seen_keys.insert(key.clone()) {
                return Err(de::Error::custom(format!(
                    "duplicate YAML mapping key '{key}'"
                )));
            }
            let val = map.next_value_seed(BudgetedYamlSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            entries.push((key, val));
        }
        Ok(OrderedYaml::Map(entries))
    }
}

fn normalize_line_endings(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "\n")
}

fn parse_yaml_ordered_doc(raw: &str) -> DomainResult<OrderedYaml> {
    let normalized = normalize_line_endings(raw);
    let mut docs = serde_yaml::Deserializer::from_str(&normalized);
    let Some(first_doc) = docs.next() else {
        return Ok(OrderedYaml::Null);
    };
    let mut budget = YamlParseBudget {
        nodes: 0,
        text_bytes: normalized.len() + MAX_YAML_ALIAS_BYTES,
    };
    let parsed = BudgetedYamlSeed {
        budget: &mut budget,
        depth: 0,
    }
    .deserialize(first_doc)
    .map_err(|e| DomainError::validation(format!("invalid YAML document: {e}")))?;

    if docs.next().is_some() {
        return Err(DomainError::validation(
            "YAML document must be a single mapping object; multi-document streams are not supported",
        ));
    }
    Ok(parsed)
}

fn parse_yaml_mapping_ordered(raw: &str) -> DomainResult<OrderedYaml> {
    let parsed = parse_yaml_ordered_doc(raw)?;
    match &parsed {
        OrderedYaml::Map(_) => Ok(parsed),
        other => Err(DomainError::validation(format!(
            "YAML document must be a mapping object, got {}",
            other.type_name()
        ))),
    }
}

/// Parses a UTF-8 YAML document into a JSON mapping object, strictly rejecting duplicate
/// mapping keys at every nesting level, YAML alias bombs (`MAX_YAML_NODES`, `MAX_YAML_DEPTH`),
/// non-string keys, multi-document streams, and non-mapping root values.
pub fn parse_yaml_mapping_strict(
    raw: &str,
) -> DomainResult<serde_json::Map<String, serde_json::Value>> {
    let ordered = parse_yaml_mapping_ordered(raw)?;
    ordered
        .to_json_map()
        .ok_or_else(|| DomainError::validation("YAML document must be a mapping object"))
}

fn parse_frontmatter_yaml_strict(
    yaml_str: &str,
) -> DomainResult<serde_json::Map<String, serde_json::Value>> {
    let parsed = parse_yaml_ordered_doc(yaml_str)
        .map_err(|e| DomainError::validation(format!("invalid YAML frontmatter: {}", e.message)))?;
    match parsed {
        OrderedYaml::Null => Ok(serde_json::Map::new()),
        OrderedYaml::Map(_) => parsed
            .to_json_map()
            .ok_or_else(|| DomainError::validation("frontmatter must be a YAML mapping object")),
        other => Err(DomainError::validation(format!(
            "frontmatter must be a YAML mapping object, got {}",
            other.type_name()
        ))),
    }
}

/// Parses a Markdown document with YAML frontmatter fenced by `---` lines.
///
/// Normalizes `CRLF`/`CR` -> `LF`. Requires an opening `---` line on line 1 and a
/// matching closing `---` line. Returns `(frontmatter_yaml_str, raw_body_str)`.
/// An empty frontmatter block yields `("", body)`.
pub fn parse_frontmatter_markdown(raw: &str) -> DomainResult<(String, String)> {
    let normalized = normalize_line_endings(raw);
    let mut rest = if let Some(r) = normalized.strip_prefix("---\n") {
        r
    } else if normalized == "---" {
        return Err(DomainError::validation(
            "Markdown frontmatter is missing closing '---' fence",
        ));
    } else {
        return Err(DomainError::validation(
            "Markdown file must begin with an opening '---' YAML frontmatter fence",
        ));
    };

    // Handle immediate closing fence (empty frontmatter: "---\n---" or "---\n---\n...")
    if let Some(body) = rest.strip_prefix("---\n") {
        return Ok((String::new(), body.to_owned()));
    }
    if rest == "---" {
        return Ok((String::new(), String::new()));
    }

    let mut fm_lines = Vec::new();
    let mut found_close = false;
    while !rest.is_empty() {
        let (line, after) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        if line == "---" {
            found_close = true;
            rest = after;
            break;
        }
        fm_lines.push(line);
        rest = after;
    }

    if !found_close {
        return Err(DomainError::validation(
            "Markdown frontmatter is missing closing '---' fence",
        ));
    }

    Ok((fm_lines.join("\n"), rest.to_owned()))
}

fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn split_known_and_extensions(
    obj: &serde_json::Map<String, serde_json::Value>,
    allowed_keys: &[&str],
    allow_x_extensions: bool,
    ctx: &str,
) -> DomainResult<BTreeMap<String, serde_json::Value>> {
    let mut extensions = BTreeMap::new();
    for (k, v) in obj {
        if allowed_keys.contains(&k.as_str()) {
            continue;
        }
        if allow_x_extensions && k.starts_with("x-") {
            extensions.insert(k.clone(), v.clone());
        } else {
            return Err(DomainError::validation(format!(
                "{ctx}: unknown property '{k}'"
            )));
        }
    }
    Ok(extensions)
}

// =============================================================================
// 3. Regex & Identifier Validators (exact OFS v0.2.0 schema patterns)
// =============================================================================

fn is_non_empty_string(s: &str) -> bool {
    !s.trim().is_empty()
}

fn is_shared_plain_name(s: &str) -> bool {
    if s.is_empty() || s == "." || s == ".." {
        return false;
    }
    !s.chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '[' | ']'))
}

fn is_shared_component_name(s: &str) -> bool {
    if s.is_empty() || s == "." || s == ".." {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    let Some(last) = s.chars().next_back() else {
        return false;
    };
    if first.is_whitespace() || last.is_whitespace() {
        return false;
    }
    !s.chars().any(|c| {
        let code = c as u32;
        code <= 0x1f
            || (0x7f..=0x9f).contains(&code)
            || matches!(c, '/' | '\\' | ':' | '*' | '?' | '[' | ']' | '@')
    })
}

fn is_valid_import_alias(alias: &str) -> bool {
    is_shared_plain_name(alias) && !alias.contains('@') && alias != "warp" && alias != "team"
}

fn parse_shared_import_ref(s: &str) -> Option<(&str, &str)> {
    let (alias, name) = s.split_once('/')?;
    if name.contains('/') {
        return None;
    }
    if !is_valid_import_alias(alias) || !is_shared_component_name(name) {
        return None;
    }
    Some((alias, name))
}

fn parse_shared_settings_import_ref(s: &str) -> Option<(&str, &str)> {
    let (alias, name) = s.split_once('/')?;
    if name.contains('/') {
        return None;
    }
    if !is_valid_import_alias(alias) || !is_shared_plain_name(name) || name.contains('@') {
        return None;
    }
    Some((alias, name))
}

fn warp_blueprint_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^warp/[a-z0-9][a-z0-9_-]*@[^@\s][^@\r\n]*$").unwrap_or_else(|_| unreachable!())
    })
}

fn warp_worker_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^warp/[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*@[^@\s][^@\r\n]*$")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn warp_worker_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^warp/[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*$")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn mcp_http_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*[hH][tT][tT][pP][sS]?://[^/\s]+").unwrap_or_else(|_| unreachable!())
    })
}

fn is_valid_inline_cron(expr: &str) -> bool {
    let cron = expr.trim();
    if !cron.starts_with('@') {
        return crate::cron::validate_cron_schedule(cron, "UTC").is_ok();
    }
    // Preserve OFS aliases and positive @every durations in addition to the
    // five-field schedules shared with the platform cron scheduler.
    static INTERVAL: OnceLock<Regex> = OnceLock::new();
    let interval = INTERVAL.get_or_init(|| {
        Regex::new(r"^@every\s+((?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:ns|us|µs|μs|ms|s|m|h))+$")
            .unwrap_or_else(|_| unreachable!())
    });
    matches!(
        cron,
        "@annually" | "@yearly" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly"
    ) || (interval.is_match(cron) && cron.bytes().any(|b| matches!(b, b'1'..=b'9')))
}

fn repo_ref_shorthand_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[^\s/:@]+:[^\s/:@]+(/[^\s/:@]+)+@[0-9a-fA-F]{40}$")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn repo_owner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^\s/:@]+(/[^\s/:@]+)*$").unwrap_or_else(|_| unreachable!()))
}

fn repo_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^\s/:@]+$").unwrap_or_else(|_| unreachable!()))
}

fn blueprint_worker_replacement_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[^/@\\\r\n]+(/[^/@\\\r\n]+)?$").unwrap_or_else(|_| unreachable!())
    })
}

fn is_valid_blueprint_stage_name(s: &str) -> bool {
    // Reserve ':' so every stage:gate key identifies a single pair and can
    // never coincide with a bare gate name.
    if !is_non_empty_string(s) || s.contains(['/', ':']) {
        return false;
    }
    !matches!(s, "start" | "end" | "foreman")
}

fn is_valid_gate_override_name(s: &str) -> bool {
    if s.is_empty() || s.contains(['/', ':']) {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    let Some(last) = s.chars().next_back() else {
        return false;
    };
    !first.is_whitespace() && !last.is_whitespace()
}

fn is_hex_sha40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_lower_hex_sha64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_source_ref(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return false;
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c == ':') {
        return false;
    }
    !is_lower_hex_sha64(trimmed)
}

fn is_valid_source_path(s: &str) -> bool {
    validate_relative_posix_path(s).is_ok()
}

fn is_valid_component_selector_entry(s: &str) -> bool {
    if !is_non_empty_string(s) || s == "." || s == ".." {
        return false;
    }
    !s.chars().any(|c| matches!(c, '/' | '\\' | ':'))
}

fn is_valid_skill_selector_entry(s: &str) -> bool {
    if !is_non_empty_string(s) {
        return false;
    }
    if s.contains('\\') || s.contains(':') || s.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return false;
    }
    !s.split('/').any(|seg| seg == "..")
}

/// RFC 7230 HTTP header token validation (`tchar+`).
pub fn is_valid_http_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

/// Returns `true` if `name` is a credential-bearing HTTP header (case-insensitive).
pub fn is_credential_bearing_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    CREDENTIAL_BEARING_HEADERS.contains(&lower.as_str())
}

fn is_absolute_runner_path(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with("\\\\") {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Deterministic glob matcher supporting `*`, `**`, `?`, and `[...]` character classes
/// (including ranges `a-z` and negation `[!...]` / `[^...]`).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    star_ti += 1;
                    ti = star_ti;
                    pi = sp;
                } else {
                    return false;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
            } else if let Some(sp) = star_pi {
                star_ti += 1;
                ti = star_ti;
                pi = sp;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = p[i] == '!' || p[i] == '^';
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            let res = if negated { !matched } else { matched };
            return Some((res, i + 1));
        }
        first = false;
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let lo = p[i];
            let hi = p[i + 2];
            if ch >= lo && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

// =============================================================================
// 4. Core Public Domain Types
// =============================================================================

/// Tri-state field representation for OFS inheritance & override semantics.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldOverride<T> {
    #[default]
    Omitted,
    Null,
    Value(T),
}

/// Role of a worker in the Factory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerRole {
    Foreman,
    Triage,
    Spec,
    Implement,
    Review,
    Verify,
    #[default]
    Custom,
}

impl WorkerRole {
    fn from_str_strict(s: &str, ctx: &str) -> DomainResult<Self> {
        match s {
            "foreman" => Ok(Self::Foreman),
            "triage" => Ok(Self::Triage),
            "spec" => Ok(Self::Spec),
            "implement" => Ok(Self::Implement),
            "review" => Ok(Self::Review),
            "verify" => Ok(Self::Verify),
            "custom" => Ok(Self::Custom),
            other => Err(DomainError::validation(format!(
                "{ctx}: invalid workerRole '{other}'"
            ))),
        }
    }
}

/// Repository declared in `factory.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositorySpec {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_forge: Option<String>,
    #[serde(default)]
    pub deferred: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Reference to an attached Factory repository (used in `requiredRepos` and `hooks[].repository`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RepositoryRef {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_forge: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Transport configuration for an MCP server entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum McpTransport {
    Stdio {
        command: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    Remote {
        url: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
}

/// One MCP server entry in `mcpServers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerEntry {
    pub transport: McpTransport,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Behavior when a hook requests approval and nobody can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOnAsk {
    #[default]
    Deny,
    FailRun,
}

/// Ordered hook source declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookSource {
    pub format: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepositoryRef>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub on_ask: HookOnAsk,
    #[serde(default)]
    pub allow_deferred: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Outbound network egress policy. An empty `{}` (`allowed_hosts` empty & `denied_hosts` empty)
/// denies all non-platform egress.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Harness credential source configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum HarnessAuthSource {
    Secret { secret_name: String },
    Environment,
}

/// Harness authentication declaration with optional extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessAuth {
    pub auth: HarnessAuthSource,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Fully resolved explicit harness configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledHarness {
    pub harness_type: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<HarnessAuth>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Sparse harness override preserving tri-state null/omitted/value semantics.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HarnessOverride {
    #[serde(default)]
    pub harness_type: FieldOverride<String>,
    #[serde(default)]
    pub model: FieldOverride<String>,
    #[serde(default)]
    pub reasoning_level: FieldOverride<String>,
    #[serde(default)]
    pub auth: FieldOverride<HarnessAuth>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Resolved execution engine selection: default harness `model` OR explicit `harness`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionSelection {
    Model { model: String },
    Harness(CompiledHarness),
}

/// GCP workload identity federation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpCloudProvider {
    pub project_number: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_email: Option<String>,
    pub workload_identity_federation_pool_id: String,
    pub workload_identity_federation_provider_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// AWS IAM role federation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsCloudProvider {
    pub role_arn: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Cloud provider identity federation section in `factory.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CloudProviders {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp: Option<GcpCloudProvider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws: Option<AwsCloudProvider>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// External integration entry in `factory.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactoryIntegration {
    pub integration_type: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Execution defaults for workers and automations (`workerDefaults` / deprecated `agentDefaults`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkerDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<CompiledHarness>,
    #[serde(default)]
    pub runner: FieldOverride<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<Vec<HookSource>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Execution defaults for scorers (`scorerDefaults`). Completely isolated from `workerDefaults`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScorerDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub runner: FieldOverride<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Prompt parameter value (`string` or `{ text: string }`, strictly forbidding `^x-`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptParamValue {
    Scalar { value: String },
    Text { text: String },
}

/// Shared component reference (`<alias>/<name>`, `warp/...`, same-source `<name>`, or cross-source).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SharedRef {
    Import {
        alias: String,
        name: String,
    },
    Warp {
        reference: String,
    },
    CrossSource {
        source: SharedSourceSpec,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        name: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        extensions: BTreeMap<String, serde_json::Value>,
    },
}

/// Shared-source repository specification in `imports/<alias>.yaml` or cross-source references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSourceSpec {
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_forge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Include/exclude component selector in an import manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentSelector {
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Parsed `imports/<alias>.yaml` (or `.yml`) manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportManifest {
    pub alias: String,
    pub source: SharedSourceSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blueprints: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runners: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automations: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorers: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routers: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<ComponentSelector>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// One bundle entry inside `warp-factory-component-exports.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ComponentBundleSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blueprints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runners: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub automations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scorers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Parsed `warp-factory-component-exports.yaml` manifest inside a shared-source directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentExportsManifest {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bundles: BTreeMap<String, ComponentBundleSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Parsed `factory.yaml` root manifest.
///
/// `secrets`, `mcp_servers`, `hooks`, and `integrations` use `Option<...>` so an explicit
/// empty list/map (`[]` / `{}`) in `factory.yaml` clears inherited `extends` values while
/// omitting the field inherits them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactoryManifest {
    pub schema_version: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_forges: Vec<String>,
    pub repositories: Vec<RepositorySpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<Vec<HookSource>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<NetworkPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_providers: Option<CloudProviders>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrations: Option<Vec<FactoryIntegration>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_defaults: Option<WorkerDefaults>,
    #[serde(default)]
    pub used_deprecated_agent_defaults: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorer_defaults: Option<ScorerDefaults>,
    #[serde(default)]
    pub has_blueprint: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Discovered `SKILL.md` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSkill {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub source_path: String,
    pub body: String,
    pub worker_scoped: bool,
}

/// Compiled shared model router (`routers/@<alias>/<name>.yaml` or imported router).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledRouter {
    pub name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub materialized_from_import: bool,
}

/// Fully compiled and inheritance-resolved Worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledWorker {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub worker_role: WorkerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawnable_by: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_servers: BTreeMap<String, McpServerEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_repos: Vec<RepositoryRef>,
    /// Worker-scoped hooks (from worker frontmatter or `workerDefaults.hooks`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_hooks: Vec<HookSource>,
    /// Effective ordered hooks: `[worker_hooks..., factory_hooks...]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_hooks: Vec<HookSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<NetworkPolicy>,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, PromptParamValue>,
    /// Effective skills visible to this worker (worker-scoped overrides Factory-wide).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub effective_skills: BTreeMap<String, CompiledSkill>,
    #[serde(default)]
    pub materialized_from_import: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

// --- Blueprint Types ---

/// Outgoing blueprint transition edge (unconditional or conditional).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledBlueprintEdge {
    pub target_stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Human-in-the-loop pause gate on a blueprint stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledGate {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    pub prompt: String,
    pub outputs: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Body of a compiled blueprint stage: leaf prompt or nested scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompiledStageBody {
    Leaf {
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_file: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        params: BTreeMap<String, PromptParamValue>,
    },
    Scope(Box<CompiledScope>),
}

/// Compiled stage inside a blueprint scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledStage {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub worker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<String>,
    /// Ordered human gates in exact declared YAML order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gates: Vec<CompiledGate>,
    /// Ordered outgoing transitions (`target_stage` is a sibling stage or `"end"`).
    pub to: Vec<CompiledBlueprintEdge>,
    pub body: CompiledStageBody,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Compiled blueprint orchestration scope (root or nested).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledScope {
    pub worker: String,
    pub depth: usize,
    pub start_to: Vec<CompiledBlueprintEdge>,
    pub stages: BTreeMap<String, CompiledStage>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Fully expanded and graph-validated Blueprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledBlueprint {
    pub root: CompiledScope,
    /// Globally unique set of all stage names across all nested scopes.
    pub all_stage_names: BTreeSet<String>,
    /// Maximum nested scope depth observed.
    pub max_scope_depth: usize,
}

// --- Automation Types ---

/// Inline cron schedule on a `provider: schedule`, `event: cron_fired` trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineSchedule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub cron: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Event or schedule trigger on an automation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationTrigger {
    pub provider: String,
    pub event: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub filter: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<InlineSchedule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Target of an automation: either a worker (with optional overrides) or a blueprint stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutomationTarget {
    Worker { worker: String },
    Stage { stage: String },
}

/// Fully compiled Automation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledAutomation {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub enabled: bool,
    pub target: AutomationTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// Explicit automation-level `secrets` override (`Some(vec![])` clears worker's secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_override: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_servers: BTreeMap<String, McpServerEntry>,
    /// Explicit automation-level `mcpServers` override (`Some(empty)` clears worker's servers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers_override: Option<BTreeMap<String, McpServerEntry>>,
    /// Additive union of target worker's `required_repos` and automation's `required_repos`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_required_repos: Vec<RepositoryRef>,
    /// Effective hooks inherited from target worker (including Factory-level hooks).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_hooks: Vec<HookSource>,
    pub triggers: Vec<AutomationTrigger>,
    pub prompt: String,
    #[serde(default)]
    pub materialized_from_import: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

// --- Runner Types ---

/// Target OS for a runner sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerOs {
    #[default]
    Linux,
    Macos,
    Windows,
}

/// Target CPU architecture for a runner sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerArch {
    X86_64,
    Aarch64,
}

/// Compute instance shape for a runner sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceShape {
    pub vcpus: u32,
    pub memory_gb: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Optional runner sandbox capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunnerCapabilities {
    #[serde(default)]
    pub computer_use: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Linux-specific runner platform settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxPlatformConfig {
    pub docker_image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_credential_secret_name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// macOS-specific runner platform settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MacPlatformConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Runner platform block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunnerPlatform {
    pub os: RunnerOs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<RunnerArch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxPlatformConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<MacPlatformConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Fully compiled Runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledRunner {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_commands: Vec<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_shape: Option<InstanceShape>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<RunnerCapabilities>,
    pub platform: RunnerPlatform,
    #[serde(default)]
    pub materialized_from_import: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

// --- Webhook Types ---

/// Inbound webhook authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookAuthMode {
    #[default]
    Token,
    UrlToken,
    Signature,
}

/// Compiled custom inbound webhook declaration (`webhooks/<name>.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledWebhook {
    pub name: String,
    pub auth_mode: WebhookAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_scheme: Option<String>,
    pub secret_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_id_header: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

// --- Scorer Types ---

/// Target scope of a quality scorer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScorerTarget {
    Workers { workers: Vec<String> },
    Stages { stages: Vec<String> },
    Task,
}

/// One classification label in a scorer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorerLabel {
    pub value: String,
    pub score: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Fully compiled Scorer (`scorers/<slug>/scorer.md`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledScorer {
    pub slug: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub target: ScorerTarget,
    pub output: String,
    pub labels: Vec<ScorerLabel>,
    pub passing_score: f64,
    pub sampling_rate: f64,
    /// Inherited ONLY from `scorerDefaults.model`, NEVER `workerDefaults.model`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_servers: BTreeMap<String, McpServerEntry>,
    pub rubric: String,
    #[serde(default)]
    pub materialized_from_import: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Verdict produced by `evaluate_scorer_classification`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorerVerdict {
    pub label: String,
    pub score: f64,
    pub passing_score: f64,
    pub passed: bool,
}

// --- Benchmark Types ---

/// Target scope of a benchmark suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BenchmarkTarget {
    Worker { worker: String },
    Stage { stage: String },
    Task,
}

/// Optional correctness scorer override inside a benchmark suite.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BenchmarkCorrectnessScorer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Explicit harness override in a benchmark configuration (no `reasoningLevel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkHarnessOverride {
    pub harness_type: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<HarnessAuth>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Per-worker model or harness override inside a benchmark configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkWorkerOverride {
    pub worker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<BenchmarkHarnessOverride>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Named variant configuration inside a benchmark suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkConfiguration {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<BenchmarkWorkerOverride>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Pinned 40-char hex SHA repository starting reference for a benchmark task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartingRepoRef {
    pub code_forge: String,
    pub owner: String,
    pub repo: String,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Compiled benchmark task (`benchmarks/<suite-slug>/tasks/<task-slug>.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledBenchmarkTask {
    pub slug: String,
    pub title: String,
    pub prompt: String,
    pub success_criteria: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub starting_repo_refs: Vec<StartingRepoRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Compiled benchmark suite (`benchmarks/<suite-slug>/suite.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledBenchmarkSuite {
    pub slug: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub target: BenchmarkTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correctness_scorer: Option<BenchmarkCorrectnessScorer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configurations: Vec<BenchmarkConfiguration>,
    pub task_order: Vec<String>,
    pub tasks: BTreeMap<String, CompiledBenchmarkTask>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Fully validated, compiled, and tamper-evident Open Factory artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledOpenFactory {
    pub schema_version: String,
    pub manifest: FactoryManifest,
    pub effective_secrets: Vec<String>,
    pub effective_mcp_servers: BTreeMap<String, McpServerEntry>,
    pub effective_factory_hooks: Vec<HookSource>,
    /// Resolved policy text, keyed by its actual bundle path. A compiled
    /// factory and its effective identity always describe the same rules.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hook_files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_network_policy: Option<NetworkPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_cloud_providers: Option<CloudProviders>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_integrations: Vec<FactoryIntegration>,
    pub effective_worker_defaults: WorkerDefaults,
    pub effective_scorer_defaults: ScorerDefaults,
    pub imports: BTreeMap<String, ImportManifest>,
    pub workers: BTreeMap<String, CompiledWorker>,
    pub foreman_worker: String,
    pub skills: BTreeMap<String, CompiledSkill>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blueprint: Option<CompiledBlueprint>,
    pub automations: BTreeMap<String, CompiledAutomation>,
    pub runners: BTreeMap<String, CompiledRunner>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routers: BTreeMap<String, CompiledRouter>,
    pub webhooks: BTreeMap<String, CompiledWebhook>,
    pub scorers: BTreeMap<String, CompiledScorer>,
    pub benchmarks: BTreeMap<String, CompiledBenchmarkSuite>,
    /// Deterministic SHA-256 hex digest over canonical JSON of this compiled factory.
    pub effective_hash: String,
}

// =============================================================================
// 5. Pure Runtime Evaluators & Canonical Lookup Helpers
// =============================================================================

/// Normalizes an authored `<alias>/<name>` reference to canonical `@<alias>/<name>` if it is
/// a shared import ref, leaving local names and already-canonical `@<alias>/<name>` unchanged.
pub fn canonicalize_component_key(authored: &str) -> String {
    if parse_shared_import_ref(authored).is_some() {
        format!("@{authored}")
    } else {
        authored.to_owned()
    }
}

/// Resolves a worker name (`local`, `<alias>/<name>`, or `@<alias>/<name>`) to the canonical
/// map key present in `compiled.workers`.
pub fn canonical_worker_key(compiled: &CompiledOpenFactory, name: &str) -> String {
    if compiled.workers.contains_key(name) {
        return name.to_owned();
    }
    let canon = canonicalize_component_key(name);
    if compiled.workers.contains_key(&canon) {
        return canon;
    }
    if let Some(stripped) = name.strip_prefix('@')
        && compiled.workers.contains_key(stripped)
    {
        return stripped.to_owned();
    }
    canon
}

/// Looks up a compiled worker by local name, `<alias>/<name>`, or `@<alias>/<name>`.
pub fn resolve_compiled_worker<'a>(
    compiled: &'a CompiledOpenFactory,
    name: &str,
) -> Option<&'a CompiledWorker> {
    let key = canonical_worker_key(compiled, name);
    compiled.workers.get(&key)
}

/// Observed runtime outcome of executing a single hook source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookRuntimeOutcome {
    Allow,
    Deny,
    AskUnanswered,
    LoadError,
    ExecError,
}

/// Result of evaluating an ordered effective hook chain `[worker_hooks..., factory_hooks...]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookEvaluationDecision {
    pub allowed: bool,
    pub fail_run: bool,
    pub diagnostics: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_by_index: Option<usize>,
}

/// Validates that every hook in `[worker_hooks..., factory_hooks...]` declares a runtime-supported
/// format (`SUPPORTED_HOOK_FORMATS`). Fails BEFORE execution even when `strict == false`.
pub fn validate_hook_runtime_capabilities(
    worker_hooks: &[HookSource],
    factory_hooks: &[HookSource],
) -> DomainResult<()> {
    for (idx, hook) in worker_hooks.iter().chain(factory_hooks.iter()).enumerate() {
        if !SUPPORTED_HOOK_FORMATS.contains(&hook.format.as_str()) {
            return Err(DomainError::contract_violation(format!(
                "effective hook[{idx}] declares unsupported format '{}'; supported formats: {:?}",
                hook.format, SUPPORTED_HOOK_FORMATS
            )));
        }
    }
    Ok(())
}

/// Pure Hook Enforcement Engine (OFS v0.2.0 §4 Hook sources and enforcement).
pub fn evaluate_effective_hooks(
    worker_hooks: &[HookSource],
    factory_hooks: &[HookSource],
    outcomes: &[HookRuntimeOutcome],
) -> DomainResult<HookEvaluationDecision> {
    validate_hook_runtime_capabilities(worker_hooks, factory_hooks)?;

    let effective: Vec<&HookSource> = worker_hooks.iter().chain(factory_hooks.iter()).collect();
    if outcomes.len() != effective.len() {
        return Err(DomainError::validation(format!(
            "hook outcomes length {} does not match effective hook count {}",
            outcomes.len(),
            effective.len()
        )));
    }

    let mut denied = false;
    let mut fail_run = false;
    let mut denied_by_index = None;
    let mut diagnostics = Vec::new();

    for (idx, (hook, outcome)) in effective.iter().zip(outcomes.iter()).enumerate() {
        match outcome {
            HookRuntimeOutcome::Allow => {}
            HookRuntimeOutcome::Deny => {
                denied = true;
                if denied_by_index.is_none() {
                    denied_by_index = Some(idx);
                }
                diagnostics.push(format!(
                    "hook[{idx}] ({}:{}) denied action",
                    hook.format, hook.path
                ));
            }
            HookRuntimeOutcome::AskUnanswered => {
                denied = true;
                if denied_by_index.is_none() {
                    denied_by_index = Some(idx);
                }
                if hook.on_ask == HookOnAsk::FailRun {
                    fail_run = true;
                    diagnostics.push(format!(
                        "hook[{idx}] ({}:{}) unanswered ask denied action and failed run",
                        hook.format, hook.path
                    ));
                } else {
                    diagnostics.push(format!(
                        "hook[{idx}] ({}:{}) unanswered ask denied action (continuing run)",
                        hook.format, hook.path
                    ));
                }
            }
            HookRuntimeOutcome::LoadError => {
                if hook.strict {
                    denied = true;
                    fail_run = true;
                    if denied_by_index.is_none() {
                        denied_by_index = Some(idx);
                    }
                    diagnostics.push(format!(
                        "strict hook[{idx}] ({}:{}) failed to load; failing run",
                        hook.format, hook.path
                    ));
                } else {
                    diagnostics.push(format!(
                        "non-strict hook[{idx}] ({}:{}) failed to load (diagnostic only)",
                        hook.format, hook.path
                    ));
                }
            }
            HookRuntimeOutcome::ExecError => {
                if hook.strict {
                    denied = true;
                    if denied_by_index.is_none() {
                        denied_by_index = Some(idx);
                    }
                    diagnostics.push(format!(
                        "strict hook[{idx}] ({}:{}) execution failed; denying action",
                        hook.format, hook.path
                    ));
                } else {
                    diagnostics.push(format!(
                        "non-strict hook[{idx}] ({}:{}) execution failed (diagnostic only)",
                        hook.format, hook.path
                    ));
                }
            }
        }
    }

    Ok(HookEvaluationDecision {
        allowed: !denied,
        fail_run,
        diagnostics,
        denied_by_index,
    })
}

/// Pure automation trigger matcher implementing logical AND over `filter` predicates
/// (absent keys act as wildcards). Returns `false` if the automation is disabled.
pub fn match_automation_triggers(
    automation: &CompiledAutomation,
    provider: &str,
    event: &str,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    if !automation.enabled {
        return false;
    }
    automation.triggers.iter().any(|trigger| {
        trigger.provider == provider
            && trigger.event == event
            && trigger.filter.iter().all(|(k, expected)| {
                payload
                    .get(k)
                    .is_some_and(|actual| filter_value_matches(expected, actual))
            })
    })
}

fn filter_value_matches(expected: &serde_json::Value, actual: &serde_json::Value) -> bool {
    match (expected, actual) {
        (serde_json::Value::Object(exp_map), serde_json::Value::Object(act_map)) => exp_map
            .iter()
            .all(|(k, v)| act_map.get(k).is_some_and(|av| filter_value_matches(v, av))),
        _ => expected == actual,
    }
}

/// Pure scorer classification evaluator.
pub fn evaluate_scorer_classification(
    scorer: &CompiledScorer,
    chosen_label: &str,
) -> DomainResult<ScorerVerdict> {
    let matched = scorer
        .labels
        .iter()
        .find(|lbl| lbl.value == chosen_label)
        .ok_or_else(|| {
            DomainError::validation(format!(
                "scorer '{}': unknown classification label '{chosen_label}'",
                scorer.name
            ))
        })?;
    Ok(ScorerVerdict {
        label: matched.value.clone(),
        score: matched.score,
        passing_score: scorer.passing_score,
        passed: matched.score >= scorer.passing_score,
    })
}

/// Result of evaluating a blueprint human gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateEvaluationStatus {
    Skipped,
    PausedAwaitingHuman,
    Satisfied,
}

/// Evaluates whether a human gate pauses execution or allows the stage to advance.
pub fn evaluate_blueprint_gate_pause(
    gate: &CompiledGate,
    condition_holds: bool,
    human_response: Option<&str>,
) -> GateEvaluationStatus {
    let gate_opens = gate.when.is_none() || condition_holds;
    if !gate_opens {
        return GateEvaluationStatus::Skipped;
    }
    match human_response {
        Some(resp) if is_non_empty_string(resp) => GateEvaluationStatus::Satisfied,
        _ => GateEvaluationStatus::PausedAwaitingHuman,
    }
}

/// Enforces the bounded blueprint stage transition budget (`DEFAULT_MAX_STAGE_TRANSITIONS = 32`,
/// hard cap `MAX_STAGE_TRANSITIONS_CAP = 128`). Returns the next transition count on success.
pub fn check_blueprint_transition_budget(
    transitions_taken: u32,
    configured_max: Option<u32>,
) -> DomainResult<u32> {
    let raw_limit = configured_max.unwrap_or(DEFAULT_MAX_STAGE_TRANSITIONS);
    if raw_limit == 0 {
        return Err(DomainError::validation(
            "blueprint max_stage_transitions must be >= 1",
        ));
    }
    let effective_limit = raw_limit.min(MAX_STAGE_TRANSITIONS_CAP);
    if transitions_taken >= effective_limit {
        return Err(DomainError::contract_violation(format!(
            "blueprint stage transition budget exhausted ({transitions_taken} >= {effective_limit})"
        )));
    }
    Ok(transitions_taken.saturating_add(1))
}

// =============================================================================
// 6. Low-Level JSON Field Extractors
// =============================================================================

fn require_non_empty_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<&'a str> {
    let val = obj
        .get(key)
        .ok_or_else(|| DomainError::validation(format!("{ctx}: missing required field '{key}'")))?;
    let s = val.as_str().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}.{key}: expected string, got {}",
            json_type_name(val)
        ))
    })?;
    if !is_non_empty_string(s) {
        return Err(DomainError::validation(format!(
            "{ctx}.{key}: must be a non-empty string containing non-whitespace"
        )));
    }
    Ok(s)
}

fn optional_non_empty_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<Option<&'a str>> {
    match obj.get(key) {
        None => Ok(None),
        Some(val) => {
            let s = val.as_str().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.{key}: expected string, got {}",
                    json_type_name(val)
                ))
            })?;
            if !is_non_empty_string(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}.{key}: must be a non-empty string"
                )));
            }
            Ok(Some(s))
        }
    }
}

fn optional_text(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<Option<String>> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected string or null, got {}",
            json_type_name(other)
        ))),
    }
}

fn optional_nullable_non_empty_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<FieldOverride<String>> {
    match obj.get(key) {
        None => Ok(FieldOverride::Omitted),
        Some(serde_json::Value::Null) => Ok(FieldOverride::Null),
        Some(serde_json::Value::String(s)) => {
            if !is_non_empty_string(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}.{key}: string value must be non-empty"
                )));
            }
            Ok(FieldOverride::Value(s.clone()))
        }
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected string or null, got {}",
            json_type_name(other)
        ))),
    }
}

fn optional_clearable_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<FieldOverride<String>> {
    match obj.get(key) {
        None => Ok(FieldOverride::Omitted),
        Some(serde_json::Value::Null) => Ok(FieldOverride::Null),
        Some(serde_json::Value::String(s)) => Ok(FieldOverride::Value(s.clone())),
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected string or null, got {}",
            json_type_name(other)
        ))),
    }
}

fn optional_bool(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    default_val: bool,
    ctx: &str,
) -> DomainResult<bool> {
    match obj.get(key) {
        None => Ok(default_val),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected boolean, got {}",
            json_type_name(other)
        ))),
    }
}

fn optional_bool_tri(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<Option<bool>> {
    match obj.get(key) {
        None => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected boolean, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_string_array(
    val: &serde_json::Value,
    require_non_empty_items: bool,
    require_unique: bool,
    min_items: usize,
    ctx: &str,
) -> DomainResult<Vec<String>> {
    let arr = val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected array, got {}",
            json_type_name(val)
        ))
    })?;
    if arr.len() < min_items {
        return Err(DomainError::validation(format!(
            "{ctx}: expected at least {min_items} item(s), got {}",
            arr.len()
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}[{idx}]: expected string, got {}",
                json_type_name(item)
            ))
        })?;
        if require_non_empty_items && !is_non_empty_string(s) {
            return Err(DomainError::validation(format!(
                "{ctx}[{idx}]: must be a non-empty string"
            )));
        }
        if require_unique && !seen.insert(s.to_owned()) {
            return Err(DomainError::validation(format!(
                "{ctx}[{idx}]: duplicate item '{s}'"
            )));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

// =============================================================================
// 7. Common Object Parsers
// =============================================================================

fn parse_prompt_param(
    val: &serde_json::Value,
    allow_empty_text: bool,
    ctx: &str,
) -> DomainResult<PromptParamValue> {
    match val {
        serde_json::Value::String(s) => {
            if !is_non_empty_string(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}: promptParam string must be non-empty"
                )));
            }
            Ok(PromptParamValue::Scalar { value: s.clone() })
        }
        serde_json::Value::Object(map) => {
            // Strictly forbid ^x- on promptParam object!
            let _ = split_known_and_extensions(map, &["text"], false, ctx)?;
            let text_val = map.get("text").ok_or_else(|| {
                DomainError::validation(format!("{ctx}: promptParam object requires 'text'"))
            })?;
            let text = text_val.as_str().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.text: expected string, got {}",
                    json_type_name(text_val)
                ))
            })?;
            if !allow_empty_text && !is_non_empty_string(text) {
                return Err(DomainError::validation(format!(
                    "{ctx}.text: must be a non-empty string"
                )));
            }
            if allow_empty_text && !text.is_empty() && !is_non_empty_string(text) {
                return Err(DomainError::validation(format!(
                    "{ctx}.text: must be empty string \"\" or contain non-whitespace"
                )));
            }
            Ok(PromptParamValue::Text {
                text: text.to_owned(),
            })
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: promptParam must be a string or {{ text }} object, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_repo_ref(val: &serde_json::Value, ctx: &str) -> DomainResult<RepositoryRef> {
    let obj = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let extensions = split_known_and_extensions(obj, &["owner", "name", "codeForge"], true, ctx)?;
    let owner = require_non_empty_str(obj, "owner", ctx)?.to_owned();
    let name = require_non_empty_str(obj, "name", ctx)?.to_owned();
    let code_forge = optional_non_empty_str(obj, "codeForge", ctx)?.map(ToOwned::to_owned);
    Ok(RepositoryRef {
        owner,
        name,
        code_forge,
        extensions,
    })
}

fn parse_required_repos(val: &serde_json::Value, ctx: &str) -> DomainResult<Vec<RepositoryRef>> {
    let arr = val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected array, got {}",
            json_type_name(val)
        ))
    })?;
    arr.iter()
        .enumerate()
        .map(|(i, item)| parse_repo_ref(item, &format!("{ctx}[{i}]")))
        .collect()
}

fn parse_mcp_servers(
    val: &serde_json::Value,
    ctx: &str,
) -> DomainResult<BTreeMap<String, McpServerEntry>> {
    let map = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let mut out = BTreeMap::new();
    for (server_name, entry_val) in map {
        if !is_non_empty_string(server_name) {
            return Err(DomainError::validation(format!(
                "{ctx}: MCP server name must be non-empty"
            )));
        }
        let sctx = format!("{ctx}.{server_name}");
        let obj = entry_val.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{sctx}: expected object, got {}",
                json_type_name(entry_val)
            ))
        })?;
        let extensions = split_known_and_extensions(
            obj,
            &["command", "args", "env", "url", "headers"],
            true,
            &sctx,
        )?;
        let has_command = obj.contains_key("command");
        let has_url = obj.contains_key("url");
        if has_command == has_url {
            return Err(DomainError::validation(format!(
                "{sctx}: must declare exactly one of 'command' or 'url'"
            )));
        }
        let transport = if has_command {
            if obj.contains_key("headers") {
                return Err(DomainError::validation(format!(
                    "{sctx}: 'headers' is only valid alongside 'url'"
                )));
            }
            let command = require_non_empty_str(obj, "command", &sctx)?.to_owned();
            let args = match obj.get("args") {
                None => Vec::new(),
                Some(v) => parse_string_array(v, false, false, 0, &format!("{sctx}.args"))?,
            };
            let env = match obj.get("env") {
                None => BTreeMap::new(),
                Some(v) => parse_string_map(v, &format!("{sctx}.env"))?,
            };
            McpTransport::Stdio { command, args, env }
        } else {
            if obj.contains_key("args") || obj.contains_key("env") {
                return Err(DomainError::validation(format!(
                    "{sctx}: 'args' and 'env' are only valid alongside 'command'"
                )));
            }
            let url = require_non_empty_str(obj, "url", &sctx)?.to_owned();
            if !mcp_http_url_re().is_match(&url) {
                return Err(DomainError::validation(format!(
                    "{sctx}.url: must be an absolute HTTP or HTTPS URL"
                )));
            }
            let headers = match obj.get("headers") {
                None => BTreeMap::new(),
                Some(v) => parse_string_map(v, &format!("{sctx}.headers"))?,
            };
            McpTransport::Remote { url, headers }
        };
        out.insert(
            server_name.clone(),
            McpServerEntry {
                transport,
                extensions,
            },
        );
    }
    Ok(out)
}

fn parse_string_map(val: &serde_json::Value, ctx: &str) -> DomainResult<BTreeMap<String, String>> {
    let map = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let s = v.as_str().ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}.{k}: expected string, got {}",
                json_type_name(v)
            ))
        })?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn parse_hooks(val: &serde_json::Value, ctx: &str) -> DomainResult<Vec<HookSource>> {
    let arr = val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected array, got {}",
            json_type_name(val)
        ))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let hctx = format!("{ctx}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{hctx}: expected object, got {}",
                json_type_name(item)
            ))
        })?;
        let extensions = split_known_and_extensions(
            obj,
            &[
                "format",
                "path",
                "repository",
                "strict",
                "onAsk",
                "allowDeferred",
            ],
            true,
            &hctx,
        )?;
        let format = require_non_empty_str(obj, "format", &hctx)?.to_owned();
        let path = require_non_empty_str(obj, "path", &hctx)?.to_owned();
        let repository = match obj.get("repository") {
            None => None,
            Some(v) => Some(parse_repo_ref(v, &format!("{hctx}.repository"))?),
        };
        let strict = optional_bool(obj, "strict", false, &hctx)?;
        let on_ask = match obj.get("onAsk") {
            None => HookOnAsk::Deny,
            Some(v) => match v.as_str() {
                Some("deny") => HookOnAsk::Deny,
                Some("fail_run") => HookOnAsk::FailRun,
                _ => {
                    return Err(DomainError::validation(format!(
                        "{hctx}.onAsk: must be 'deny' or 'fail_run'"
                    )));
                }
            },
        };
        let allow_deferred = optional_bool(obj, "allowDeferred", false, &hctx)?;
        if allow_deferred && repository.is_none() {
            return Err(DomainError::validation(format!(
                "{hctx}: allowDeferred=true requires 'repository'"
            )));
        }
        if repository.is_some() {
            validate_relative_posix_path(&path).map_err(|_| {
                DomainError::validation(format!(
                    "{hctx}.path: repository hook path '{path}' must be relative using '/' separators without '..'"
                ))
            })?;
        } else if !is_absolute_runner_path(&path) {
            return Err(DomainError::validation(format!(
                "{hctx}.path: hook without 'repository' must use an absolute path for the runner OS, got '{path}'"
            )));
        }
        out.push(HookSource {
            format,
            path,
            repository,
            strict,
            on_ask,
            allow_deferred,
            extensions,
        });
    }
    Ok(out)
}

fn parse_network_policy(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<FieldOverride<NetworkPolicy>> {
    match obj.get(key) {
        None => Ok(FieldOverride::Omitted),
        Some(serde_json::Value::Null) => Ok(FieldOverride::Null),
        Some(serde_json::Value::Object(np)) => {
            let np_ctx = format!("{ctx}.{key}");
            let extensions =
                split_known_and_extensions(np, &["allowedHosts", "deniedHosts"], true, &np_ctx)?;
            let allowed_hosts = match np.get("allowedHosts") {
                None => Vec::new(),
                Some(v) => {
                    parse_string_array(v, true, false, 0, &format!("{np_ctx}.allowedHosts"))?
                }
            };
            let denied_hosts = match np.get("deniedHosts") {
                None => Vec::new(),
                Some(v) => parse_string_array(v, true, false, 0, &format!("{np_ctx}.deniedHosts"))?,
            };
            Ok(FieldOverride::Value(NetworkPolicy {
                allowed_hosts,
                denied_hosts,
                extensions,
            }))
        }
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected object or null, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_harness_auth_override(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<FieldOverride<HarnessAuth>> {
    match obj.get(key) {
        None => Ok(FieldOverride::Omitted),
        Some(serde_json::Value::Null) => Ok(FieldOverride::Null),
        Some(serde_json::Value::Object(aobj)) => {
            let actx = format!("{ctx}.{key}");
            let extensions =
                split_known_and_extensions(aobj, &["source", "secretName"], true, &actx)?;
            let source = require_non_empty_str(aobj, "source", &actx)?;
            let auth = match source {
                "secret" => {
                    let secret_name = require_non_empty_str(aobj, "secretName", &actx)?.to_owned();
                    HarnessAuthSource::Secret { secret_name }
                }
                "environment" => {
                    if aobj.contains_key("secretName") {
                        return Err(DomainError::validation(format!(
                            "{actx}: 'secretName' is disallowed when source is 'environment'"
                        )));
                    }
                    HarnessAuthSource::Environment
                }
                other => {
                    return Err(DomainError::validation(format!(
                        "{actx}.source: expected 'secret' or 'environment', got '{other}'"
                    )));
                }
            };
            Ok(FieldOverride::Value(HarnessAuth { auth, extensions }))
        }
        Some(other) => Err(DomainError::validation(format!(
            "{ctx}.{key}: expected object or null, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_harness_default(val: &serde_json::Value, ctx: &str) -> DomainResult<CompiledHarness> {
    let obj = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let extensions =
        split_known_and_extensions(obj, &["type", "model", "reasoningLevel", "auth"], true, ctx)?;
    let harness_type = require_non_empty_str(obj, "type", ctx)?.to_owned();
    let model_val = obj
        .get("model")
        .ok_or_else(|| DomainError::validation(format!("{ctx}: missing required field 'model'")))?;
    let model = model_val
        .as_str()
        .ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}.model: expected string, got {}",
                json_type_name(model_val)
            ))
        })?
        .to_owned();
    let reasoning_level = match optional_nullable_non_empty_str(obj, "reasoningLevel", ctx)? {
        FieldOverride::Value(v) => Some(v),
        FieldOverride::Omitted | FieldOverride::Null => None,
    };
    let auth = match parse_harness_auth_override(obj, "auth", ctx)? {
        FieldOverride::Value(a) => Some(a),
        FieldOverride::Omitted | FieldOverride::Null => None,
    };
    Ok(CompiledHarness {
        harness_type,
        model,
        reasoning_level,
        auth,
        extensions,
    })
}

fn parse_harness_override(val: &serde_json::Value, ctx: &str) -> DomainResult<HarnessOverride> {
    let obj = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let extensions =
        split_known_and_extensions(obj, &["type", "model", "reasoningLevel", "auth"], true, ctx)?;
    let harness_type = optional_nullable_non_empty_str(obj, "type", ctx)?;
    let model = optional_clearable_str(obj, "model", ctx)?;
    let reasoning_level = optional_clearable_str(obj, "reasoningLevel", ctx)?;
    let auth = parse_harness_auth_override(obj, "auth", ctx)?;

    let has_valid_field = matches!(harness_type, FieldOverride::Value(_))
        || matches!(model, FieldOverride::Value(_))
        || !matches!(reasoning_level, FieldOverride::Omitted)
        || !matches!(auth, FieldOverride::Omitted);

    if !has_valid_field {
        return Err(DomainError::validation(format!(
            "{ctx}: harnessOverride must declare at least one of non-null 'type', non-null 'model', 'reasoningLevel', or 'auth'"
        )));
    }

    Ok(HarnessOverride {
        harness_type,
        model,
        reasoning_level,
        auth,
        extensions,
    })
}

fn parse_shared_source_spec(val: &serde_json::Value, ctx: &str) -> DomainResult<SharedSourceSpec> {
    match val {
        serde_json::Value::String(s) => parse_shared_source_shorthand(s, ctx),
        serde_json::Value::Object(obj) => {
            let extensions =
                split_known_and_extensions(obj, &["owner", "repo", "codeForge", "ref"], true, ctx)?;
            let owner = require_non_empty_str(obj, "owner", ctx)?.to_owned();
            if owner.contains('@') || owner.contains(':') {
                return Err(DomainError::validation(format!(
                    "{ctx}.owner: must not contain '@' or ':'"
                )));
            }
            let repo = require_non_empty_str(obj, "repo", ctx)?.to_owned();
            if repo.contains('/') || repo.contains('@') || repo.contains(':') {
                return Err(DomainError::validation(format!(
                    "{ctx}.repo: must not contain '/', '@', or ':'"
                )));
            }
            let code_forge = match optional_nullable_non_empty_str(obj, "codeForge", ctx)? {
                FieldOverride::Value(v) => Some(v),
                FieldOverride::Omitted | FieldOverride::Null => None,
            };
            let git_ref = match obj.get("ref") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(r)) => {
                    if !is_valid_source_ref(r) {
                        return Err(DomainError::validation(format!(
                            "{ctx}.ref: invalid git ref '{r}' (leading '-', whitespace, ':', or 64-char SHA are forbidden)"
                        )));
                    }
                    Some(r.trim().to_owned())
                }
                Some(other) => {
                    return Err(DomainError::validation(format!(
                        "{ctx}.ref: expected string or null, got {}",
                        json_type_name(other)
                    )));
                }
            };
            Ok(SharedSourceSpec {
                owner,
                repo,
                code_forge,
                git_ref,
                extensions,
            })
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: expected shorthand string or source object, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_shared_source_shorthand(raw: &str, ctx: &str) -> DomainResult<SharedSourceSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::validation(format!(
            "{ctx}: source shorthand cannot be empty"
        )));
    }
    let (without_ref, git_ref) = if let Some(at_idx) = trimmed.rfind('@') {
        let before = &trimmed[..at_idx];
        let r = &trimmed[at_idx + 1..];
        if before.contains('@') {
            return Err(DomainError::validation(format!(
                "{ctx}: source shorthand '{raw}' cannot contain multiple '@' characters"
            )));
        }
        if !is_valid_source_ref(r) {
            return Err(DomainError::validation(format!(
                "{ctx}: invalid ref '{r}' in source shorthand '{raw}'"
            )));
        }
        (before, Some(r.trim().to_owned()))
    } else {
        (trimmed, None)
    };

    let (code_forge, owner_repo) = if let Some(colon_idx) = without_ref.find(':') {
        let host = without_ref[..colon_idx].trim();
        let rest = without_ref[colon_idx + 1..].trim();
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_whitespace() || c == '/' || c == '@')
            || rest.contains(':')
        {
            return Err(DomainError::validation(format!(
                "{ctx}: invalid host/forge prefix in source shorthand '{raw}'"
            )));
        }
        (Some(host.to_owned()), rest)
    } else {
        (None, without_ref)
    };

    let (owner, repo) = owner_repo.rsplit_once('/').ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: source shorthand '{raw}' must include '<owner>/<repo>'"
        ))
    })?;
    if !is_non_empty_string(owner)
        || owner.starts_with('/')
        || owner.contains('@')
        || owner.contains(':')
        || !is_non_empty_string(repo)
        || repo.contains('/')
        || repo.contains('@')
        || repo.contains(':')
    {
        return Err(DomainError::validation(format!(
            "{ctx}: invalid '<owner>/<repo>' in source shorthand '{raw}'"
        )));
    }

    Ok(SharedSourceSpec {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        code_forge,
        git_ref,
        extensions: BTreeMap::new(),
    })
}

fn parse_shared_ref(
    val: &serde_json::Value,
    allow_warp_worker: bool,
    allow_warp_blueprint: bool,
    settings_only_plain_name: bool,
    same_source_alias: Option<&str>,
    ctx: &str,
) -> DomainResult<SharedRef> {
    match val {
        serde_json::Value::String(s) => {
            if allow_warp_worker && warp_worker_ref_re().is_match(s) {
                return Ok(SharedRef::Warp {
                    reference: s.clone(),
                });
            }
            if allow_warp_blueprint && warp_blueprint_ref_re().is_match(s) {
                return Ok(SharedRef::Warp {
                    reference: s.clone(),
                });
            }
            let parsed = if settings_only_plain_name {
                parse_shared_settings_import_ref(s)
            } else {
                parse_shared_import_ref(s)
            };
            if let Some((alias, name)) = parsed {
                return Ok(SharedRef::Import {
                    alias: alias.to_owned(),
                    name: name.to_owned(),
                });
            }
            // Inside a shared-source directory, plain `<name>` references a component in the same source!
            if let Some(alias) = same_source_alias {
                let valid_local = if settings_only_plain_name {
                    is_shared_plain_name(s) && !s.contains('@')
                } else {
                    is_shared_component_name(s)
                };
                if valid_local {
                    return Ok(SharedRef::Import {
                        alias: alias.to_owned(),
                        name: s.clone(),
                    });
                }
            }
            Err(DomainError::validation(format!(
                "{ctx}: invalid shared component reference '{s}'"
            )))
        }
        serde_json::Value::Object(obj) => {
            let extensions =
                split_known_and_extensions(obj, &["source", "path", "name"], true, ctx)?;
            let source_val = obj.get("source").ok_or_else(|| {
                DomainError::validation(format!("{ctx}: cross-source ref requires 'source'"))
            })?;
            let source = parse_shared_source_spec(source_val, &format!("{ctx}.source"))?;
            let path = match optional_non_empty_str(obj, "path", ctx)? {
                None => None,
                Some(p) => {
                    if !is_valid_source_path(p) {
                        return Err(DomainError::validation(format!(
                            "{ctx}.path: invalid source path '{p}'"
                        )));
                    }
                    Some(p.to_owned())
                }
            };
            let name = require_non_empty_str(obj, "name", ctx)?;
            let valid_name = if settings_only_plain_name {
                is_shared_plain_name(name)
            } else {
                is_shared_component_name(name)
            };
            if !valid_name {
                return Err(DomainError::validation(format!(
                    "{ctx}.name: invalid shared component name '{name}'"
                )));
            }
            Ok(SharedRef::CrossSource {
                source,
                path,
                name: name.to_owned(),
                extensions,
            })
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: expected shared reference string or object, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_worker_defaults(val: &serde_json::Value, ctx: &str) -> DomainResult<WorkerDefaults> {
    let obj = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let extensions = split_known_and_extensions(
        obj,
        &[
            "model",
            "harness",
            "runner",
            "secrets",
            "mcpServers",
            "hooks",
        ],
        true,
        ctx,
    )?;
    if obj.contains_key("model") && obj.contains_key("harness") {
        return Err(DomainError::validation(format!(
            "{ctx}: 'model' and 'harness' are mutually exclusive"
        )));
    }
    let model = optional_non_empty_str(obj, "model", ctx)?.map(ToOwned::to_owned);
    let harness = match obj.get("harness") {
        None => None,
        Some(v) => Some(parse_harness_default(v, &format!("{ctx}.harness"))?),
    };
    let runner = optional_nullable_non_empty_str(obj, "runner", ctx)?;
    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            false,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };
    let hooks = match obj.get("hooks") {
        None => None,
        Some(v) => Some(parse_hooks(v, &format!("{ctx}.hooks"))?),
    };
    Ok(WorkerDefaults {
        model,
        harness,
        runner,
        secrets,
        mcp_servers,
        hooks,
        extensions,
    })
}

fn parse_scorer_defaults(val: &serde_json::Value, ctx: &str) -> DomainResult<ScorerDefaults> {
    let obj = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let extensions = split_known_and_extensions(
        obj,
        &["model", "runner", "secrets", "mcpServers"],
        true,
        ctx,
    )?;
    let model = optional_non_empty_str(obj, "model", ctx)?.map(ToOwned::to_owned);
    let runner = optional_nullable_non_empty_str(obj, "runner", ctx)?;
    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            false,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };
    Ok(ScorerDefaults {
        model,
        runner,
        secrets,
        mcp_servers,
        extensions,
    })
}

fn parse_cloud_providers(val: &serde_json::Value, ctx: &str) -> DomainResult<CloudProviders> {
    let obj = val.as_object().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            json_type_name(val)
        ))
    })?;
    let extensions = split_known_and_extensions(obj, &["gcp", "aws"], true, ctx)?;
    let gcp = match obj.get("gcp") {
        None => None,
        Some(gval) => {
            let gctx = format!("{ctx}.gcp");
            let gobj = gval.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{gctx}: expected object, got {}",
                    json_type_name(gval)
                ))
            })?;
            let gext = split_known_and_extensions(
                gobj,
                &[
                    "projectNumber",
                    "serviceAccountEmail",
                    "workloadIdentityFederationPoolId",
                    "workloadIdentityFederationProviderId",
                ],
                true,
                &gctx,
            )?;
            Some(GcpCloudProvider {
                project_number: require_non_empty_str(gobj, "projectNumber", &gctx)?.to_owned(),
                service_account_email: optional_non_empty_str(gobj, "serviceAccountEmail", &gctx)?
                    .map(ToOwned::to_owned),
                workload_identity_federation_pool_id: require_non_empty_str(
                    gobj,
                    "workloadIdentityFederationPoolId",
                    &gctx,
                )?
                .to_owned(),
                workload_identity_federation_provider_id: require_non_empty_str(
                    gobj,
                    "workloadIdentityFederationProviderId",
                    &gctx,
                )?
                .to_owned(),
                extensions: gext,
            })
        }
    };
    let aws = match obj.get("aws") {
        None => None,
        Some(aval) => {
            let actx = format!("{ctx}.aws");
            let aobj = aval.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{actx}: expected object, got {}",
                    json_type_name(aval)
                ))
            })?;
            let aext = split_known_and_extensions(aobj, &["roleArn"], true, &actx)?;
            Some(AwsCloudProvider {
                role_arn: require_non_empty_str(aobj, "roleArn", &actx)?.to_owned(),
                extensions: aext,
            })
        }
    };
    Ok(CloudProviders {
        gcp,
        aws,
        extensions,
    })
}

fn parse_integrations(val: &serde_json::Value, ctx: &str) -> DomainResult<Vec<FactoryIntegration>> {
    let arr = val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected array, got {}",
            json_type_name(val)
        ))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_raw = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        if seen_raw.contains(&item) {
            return Err(DomainError::validation(format!(
                "{ctx}[{idx}]: duplicate integration entry"
            )));
        }
        seen_raw.push(item);
        let ictx = format!("{ctx}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{ictx}: expected object, got {}",
                json_type_name(item)
            ))
        })?;
        let extensions = split_known_and_extensions(obj, &["type"], true, &ictx)?;
        let integration_type = require_non_empty_str(obj, "type", &ictx)?.to_owned();
        out.push(FactoryIntegration {
            integration_type,
            extensions,
        });
    }
    Ok(out)
}

// =============================================================================
// 8. Resource-Specific Raw IR & Parsers
// =============================================================================

#[derive(Debug, Clone)]
struct RawSettingsBlock {
    extends: Vec<SettingsParent>,
    description: Option<Option<String>>,
    secrets: Option<Vec<String>>,
    mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    hooks: Option<Vec<HookSource>>,
    network_policy: FieldOverride<NetworkPolicy>,
    cloud_providers: Option<CloudProviders>,
    integrations: Option<Vec<FactoryIntegration>>,
    worker_defaults: Option<WorkerDefaults>,
    scorer_defaults: Option<ScorerDefaults>,
}

#[derive(Debug, Clone)]
enum SettingsParent {
    SameSource(String),
    CrossSource {
        source: SharedSourceSpec,
        path: Option<String>,
        name: String,
    },
}

fn parse_settings_block(raw_yaml: &str, ctx: &str) -> DomainResult<RawSettingsBlock> {
    let obj = parse_yaml_mapping_strict(raw_yaml)?;
    let _ext = split_known_and_extensions(
        &obj,
        &[
            "extends",
            "description",
            "secrets",
            "mcpServers",
            "hooks",
            "networkPolicy",
            "cloudProviders",
            "integrations",
            "workerDefaults",
            "agentDefaults",
            "scorerDefaults",
        ],
        true,
        ctx,
    )?;
    if obj.contains_key("workerDefaults") && obj.contains_key("agentDefaults") {
        return Err(DomainError::validation(format!(
            "{ctx}: 'workerDefaults' and 'agentDefaults' are mutually exclusive"
        )));
    }
    let extends = match obj.get("extends") {
        None => Vec::new(),
        Some(serde_json::Value::Array(arr)) => {
            if arr.is_empty() {
                return Err(DomainError::validation(format!(
                    "{ctx}.extends: array must contain at least 1 item"
                )));
            }
            let mut seen = Vec::new();
            let mut parents = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                if seen.contains(&item) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.extends[{i}]: duplicate parent settings reference"
                    )));
                }
                seen.push(item);
                parents.push(parse_settings_parent_ref(
                    item,
                    &format!("{ctx}.extends[{i}]"),
                )?);
            }
            parents
        }
        Some(single) => vec![parse_settings_parent_ref(
            single,
            &format!("{ctx}.extends"),
        )?],
    };

    let description = if obj.contains_key("description") {
        Some(optional_text(&obj, "description", ctx)?)
    } else {
        None
    };
    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            true,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };
    let hooks = match obj.get("hooks") {
        None => None,
        Some(v) => Some(parse_hooks(v, &format!("{ctx}.hooks"))?),
    };
    let network_policy = parse_network_policy(&obj, "networkPolicy", ctx)?;
    let cloud_providers = match obj.get("cloudProviders") {
        None => None,
        Some(v) => Some(parse_cloud_providers(v, &format!("{ctx}.cloudProviders"))?),
    };
    let integrations = match obj.get("integrations") {
        None => None,
        Some(v) => Some(parse_integrations(v, &format!("{ctx}.integrations"))?),
    };
    let worker_defaults = match obj
        .get("workerDefaults")
        .or_else(|| obj.get("agentDefaults"))
    {
        None => None,
        Some(v) => Some(parse_worker_defaults(v, &format!("{ctx}.workerDefaults"))?),
    };
    let scorer_defaults = match obj.get("scorerDefaults") {
        None => None,
        Some(v) => Some(parse_scorer_defaults(v, &format!("{ctx}.scorerDefaults"))?),
    };

    Ok(RawSettingsBlock {
        extends,
        description,
        secrets,
        mcp_servers,
        hooks,
        network_policy,
        cloud_providers,
        integrations,
        worker_defaults,
        scorer_defaults,
    })
}

fn parse_settings_parent_ref(val: &serde_json::Value, ctx: &str) -> DomainResult<SettingsParent> {
    match val {
        serde_json::Value::String(s) => {
            if !is_shared_plain_name(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}: invalid shared settings name '{s}'"
                )));
            }
            Ok(SettingsParent::SameSource(s.clone()))
        }
        serde_json::Value::Object(_) => {
            match parse_shared_ref(val, false, false, true, None, ctx)? {
                SharedRef::CrossSource {
                    source, path, name, ..
                } => Ok(SettingsParent::CrossSource { source, path, name }),
                _ => Err(DomainError::validation(format!(
                    "{ctx}: invalid settings parent reference"
                ))),
            }
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: expected settings name or cross-source object, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_import_manifest(alias: &str, raw_yaml: &str) -> DomainResult<ImportManifest> {
    let ctx = format!("imports/{alias}.yaml");
    if !is_valid_import_alias(alias) {
        return Err(DomainError::validation(format!(
            "{ctx}: invalid import alias '{alias}' (must be space-free and not 'warp' or 'team')"
        )));
    }
    let obj = parse_yaml_mapping_strict(raw_yaml)?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "source",
            "path",
            "bundles",
            "blueprints",
            "workers",
            "settings",
            "runners",
            "automations",
            "scorers",
            "routers",
            "skills",
        ],
        true,
        &ctx,
    )?;
    let source_val = obj.get("source").ok_or_else(|| {
        DomainError::validation(format!("{ctx}: missing required field 'source'"))
    })?;
    let source = parse_shared_source_spec(source_val, &format!("{ctx}.source"))?;
    let path = match optional_non_empty_str(&obj, "path", &ctx)? {
        None => None,
        Some(p) => {
            if !is_valid_source_path(p) {
                return Err(DomainError::validation(format!(
                    "{ctx}.path: invalid source path '{p}'"
                )));
            }
            Some(p.to_owned())
        }
    };
    let bundles = match obj.get("bundles") {
        None => Vec::new(),
        Some(v) => {
            let items = parse_string_array(v, true, true, 1, &format!("{ctx}.bundles"))?;
            for b in &items {
                if !is_shared_plain_name(b) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.bundles: invalid bundle name '{b}'"
                    )));
                }
            }
            items
        }
    };

    let parse_sel = |field: &str, is_skill: bool| -> DomainResult<Option<ComponentSelector>> {
        let Some(v) = obj.get(field) else {
            return Ok(None);
        };
        let sctx = format!("{ctx}.{field}");
        let sobj = v.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{sctx}: expected object, got {}",
                json_type_name(v)
            ))
        })?;
        let sext = split_known_and_extensions(sobj, &["include", "exclude"], true, &sctx)?;
        let inc_val = sobj.get("include").ok_or_else(|| {
            DomainError::validation(format!("{sctx}: missing required field 'include'"))
        })?;
        let include = parse_string_array(inc_val, true, false, 1, &format!("{sctx}.include"))?;
        for item in &include {
            let ok = if is_skill {
                is_valid_skill_selector_entry(item)
            } else {
                is_valid_component_selector_entry(item)
            };
            if !ok {
                return Err(DomainError::validation(format!(
                    "{sctx}.include: invalid selector entry '{item}'"
                )));
            }
        }
        let exclude = match sobj.get("exclude") {
            None => Vec::new(),
            Some(ev) => {
                let items = parse_string_array(ev, true, false, 0, &format!("{sctx}.exclude"))?;
                for item in &items {
                    let ok = if is_skill {
                        is_valid_skill_selector_entry(item)
                    } else {
                        is_valid_component_selector_entry(item)
                    };
                    if !ok {
                        return Err(DomainError::validation(format!(
                            "{sctx}.exclude: invalid selector entry '{item}'"
                        )));
                    }
                }
                items
            }
        };
        Ok(Some(ComponentSelector {
            include,
            exclude,
            extensions: sext,
        }))
    };

    Ok(ImportManifest {
        alias: alias.to_owned(),
        source,
        path,
        bundles,
        blueprints: parse_sel("blueprints", false)?,
        workers: parse_sel("workers", false)?,
        settings: parse_sel("settings", false)?,
        runners: parse_sel("runners", false)?,
        automations: parse_sel("automations", false)?,
        scorers: parse_sel("scorers", false)?,
        routers: parse_sel("routers", false)?,
        skills: parse_sel("skills", true)?,
        extensions,
    })
}

fn parse_component_exports_manifest(
    raw_yaml: &str,
    ctx: &str,
) -> DomainResult<ComponentExportsManifest> {
    let obj = parse_yaml_mapping_strict(raw_yaml)?;
    let extensions = split_known_and_extensions(
        &obj,
        &["schemaVersion", "displayName", "bundles"],
        true,
        ctx,
    )?;
    let schema_version = require_non_empty_str(&obj, "schemaVersion", ctx)?;
    if schema_version != OFS_SCHEMA_VERSION {
        return Err(DomainError::validation(format!(
            "{ctx}.schemaVersion: expected '{OFS_SCHEMA_VERSION}', got '{schema_version}'"
        )));
    }
    let display_name = optional_text(&obj, "displayName", ctx)?;
    let mut bundles = BTreeMap::new();
    if let Some(bval) = obj.get("bundles") {
        let bmap = bval.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}.bundles: expected object, got {}",
                json_type_name(bval)
            ))
        })?;
        for (bname, spec_val) in bmap {
            if !is_shared_plain_name(bname) {
                return Err(DomainError::validation(format!(
                    "{ctx}.bundles: invalid bundle name '{bname}'"
                )));
            }
            let bctx = format!("{ctx}.bundles.{bname}");
            let bobj = spec_val.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{bctx}: expected object, got {}",
                    json_type_name(spec_val)
                ))
            })?;
            let bext = split_known_and_extensions(
                bobj,
                &[
                    "blueprints",
                    "workers",
                    "settings",
                    "runners",
                    "automations",
                    "scorers",
                    "routers",
                    "skills",
                ],
                true,
                &bctx,
            )?;
            let parse_list = |field: &str, is_skill: bool| -> DomainResult<Vec<String>> {
                let Some(lv) = bobj.get(field) else {
                    return Ok(Vec::new());
                };
                let items = parse_string_array(lv, true, false, 0, &format!("{bctx}.{field}"))?;
                for item in &items {
                    let ok = if is_skill {
                        is_valid_skill_selector_entry(item)
                    } else {
                        is_valid_component_selector_entry(item)
                    };
                    if !ok {
                        return Err(DomainError::validation(format!(
                            "{bctx}.{field}: invalid entry '{item}'"
                        )));
                    }
                }
                Ok(items)
            };
            bundles.insert(
                bname.clone(),
                ComponentBundleSpec {
                    blueprints: parse_list("blueprints", false)?,
                    workers: parse_list("workers", false)?,
                    settings: parse_list("settings", false)?,
                    runners: parse_list("runners", false)?,
                    automations: parse_list("automations", false)?,
                    scorers: parse_list("scorers", false)?,
                    routers: parse_list("routers", false)?,
                    skills: parse_list("skills", true)?,
                    extensions: bext,
                },
            );
        }
    }

    Ok(ComponentExportsManifest {
        schema_version: schema_version.to_owned(),
        display_name,
        bundles,
        extensions,
    })
}

fn parse_factory_manifest(raw_yaml: &str) -> DomainResult<(FactoryManifest, Option<OrderedYaml>)> {
    let ctx = "factory.yaml";
    let ordered = parse_yaml_mapping_ordered(raw_yaml)?;
    let raw_blueprint = ordered.map_get("blueprint").cloned();
    let obj = ordered
        .to_json_map()
        .ok_or_else(|| DomainError::validation("factory.yaml must be a mapping object"))?;

    let extensions = split_known_and_extensions(
        &obj,
        &[
            "schemaVersion",
            "name",
            "description",
            "codeForges",
            "repositories",
            "secrets",
            "mcpServers",
            "hooks",
            "networkPolicy",
            "cloudProviders",
            "integrations",
            "extends",
            "workerDefaults",
            "agentDefaults",
            "scorerDefaults",
            "blueprint",
        ],
        true,
        ctx,
    )?;

    let schema_version = require_non_empty_str(&obj, "schemaVersion", ctx)?;
    if schema_version != OFS_SCHEMA_VERSION {
        return Err(DomainError::validation(format!(
            "{ctx}.schemaVersion: expected '{OFS_SCHEMA_VERSION}', got '{schema_version}'"
        )));
    }
    let name = require_non_empty_str(&obj, "name", ctx)?.to_owned();
    let description = optional_text(&obj, "description", ctx)?;

    let code_forges = match obj.get("codeForges") {
        None => Vec::new(),
        Some(v) => parse_string_array(v, true, true, 0, &format!("{ctx}.codeForges"))?,
    };

    let repos_val = obj.get("repositories").ok_or_else(|| {
        DomainError::validation(format!("{ctx}: missing required field 'repositories'"))
    })?;
    let repos_arr = repos_val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}.repositories: expected array, got {}",
            json_type_name(repos_val)
        ))
    })?;
    let mut repositories = Vec::with_capacity(repos_arr.len());
    let mut seen_repo_keys = BTreeSet::new();
    for (idx, item) in repos_arr.iter().enumerate() {
        let rctx = format!("{ctx}.repositories[{idx}]");
        let robj = item.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{rctx}: expected object, got {}",
                json_type_name(item)
            ))
        })?;
        let rext = split_known_and_extensions(
            robj,
            &["owner", "name", "codeForge", "deferred"],
            true,
            &rctx,
        )?;
        let owner = require_non_empty_str(robj, "owner", &rctx)?.to_owned();
        let rname = require_non_empty_str(robj, "name", &rctx)?.to_owned();
        let code_forge = optional_non_empty_str(robj, "codeForge", &rctx)?.map(ToOwned::to_owned);
        let deferred = optional_bool(robj, "deferred", false, &rctx)?;

        if code_forges.len() > 1 && code_forge.is_none() {
            return Err(DomainError::validation(format!(
                "{rctx}: 'codeForge' is required when factory.yaml declares multiple codeForges"
            )));
        }
        if !code_forges.is_empty()
            && let Some(cf) = &code_forge
            && !code_forges.contains(cf)
        {
            return Err(DomainError::validation(format!(
                "{rctx}.codeForge: '{cf}' is not listed in factory.yaml codeForges"
            )));
        }

        let effective_forge = code_forge
            .clone()
            .or_else(|| (code_forges.len() == 1).then(|| code_forges[0].clone()));
        let key = (effective_forge, owner.clone(), rname.clone());
        if !seen_repo_keys.insert(key) {
            return Err(DomainError::validation(format!(
                "{rctx}: duplicate repository '{owner}/{rname}'"
            )));
        }

        repositories.push(RepositorySpec {
            owner,
            name: rname,
            code_forge,
            deferred,
            extensions: rext,
        });
    }

    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            true,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };
    let hooks = match obj.get("hooks") {
        None => None,
        Some(v) => Some(parse_hooks(v, &format!("{ctx}.hooks"))?),
    };
    let network_policy = match parse_network_policy(&obj, "networkPolicy", ctx)? {
        FieldOverride::Value(np) => Some(np),
        FieldOverride::Omitted | FieldOverride::Null => None,
    };
    let cloud_providers = match obj.get("cloudProviders") {
        None => None,
        Some(v) => Some(parse_cloud_providers(v, &format!("{ctx}.cloudProviders"))?),
    };
    let integrations = match obj.get("integrations") {
        None => None,
        Some(v) => Some(parse_integrations(v, &format!("{ctx}.integrations"))?),
    };

    let has_worker_defaults = obj.contains_key("workerDefaults");
    let has_agent_defaults = obj.contains_key("agentDefaults");
    let has_extends = obj.contains_key("extends");
    if has_worker_defaults && has_agent_defaults {
        return Err(DomainError::validation(format!(
            "{ctx}: 'workerDefaults' and 'agentDefaults' are mutually exclusive"
        )));
    }
    if !has_worker_defaults && !has_agent_defaults && !has_extends {
        return Err(DomainError::validation(format!(
            "{ctx}: must declare at least one of 'extends', 'workerDefaults', or 'agentDefaults'"
        )));
    }

    let extends = match obj.get("extends") {
        None => Vec::new(),
        Some(serde_json::Value::String(s)) => {
            if parse_shared_settings_import_ref(s).is_none() {
                return Err(DomainError::validation(format!(
                    "{ctx}.extends: invalid shared settings reference '{s}'"
                )));
            }
            vec![s.clone()]
        }
        Some(v @ serde_json::Value::Array(_)) => {
            let items = parse_string_array(v, true, true, 1, &format!("{ctx}.extends"))?;
            for item in &items {
                if parse_shared_settings_import_ref(item).is_none() {
                    return Err(DomainError::validation(format!(
                        "{ctx}.extends: invalid shared settings reference '{item}'"
                    )));
                }
            }
            items
        }
        Some(other) => {
            return Err(DomainError::validation(format!(
                "{ctx}.extends: expected string or non-empty array, got {}",
                json_type_name(other)
            )));
        }
    };

    let worker_defaults = match obj
        .get("workerDefaults")
        .or_else(|| obj.get("agentDefaults"))
    {
        None => None,
        Some(v) => Some(parse_worker_defaults(v, &format!("{ctx}.workerDefaults"))?),
    };
    let scorer_defaults = match obj.get("scorerDefaults") {
        None => None,
        Some(v) => Some(parse_scorer_defaults(v, &format!("{ctx}.scorerDefaults"))?),
    };

    let manifest = FactoryManifest {
        schema_version: schema_version.to_owned(),
        name,
        description,
        code_forges,
        repositories,
        secrets,
        mcp_servers,
        hooks,
        network_policy,
        cloud_providers,
        integrations,
        extends,
        worker_defaults,
        used_deprecated_agent_defaults: has_agent_defaults,
        scorer_defaults,
        has_blueprint: raw_blueprint.is_some(),
        extensions,
    };
    Ok((manifest, raw_blueprint))
}

// --- Raw Worker ---

#[derive(Debug, Clone)]
struct RawWorker {
    extends: Option<SharedRef>,
    params: BTreeMap<String, PromptParamValue>,
    description: FieldOverride<String>,
    worker_role: FieldOverride<WorkerRole>,
    spawnable_by: Option<Vec<String>>,
    model: FieldOverride<String>,
    harness: Option<HarnessOverride>,
    runner: FieldOverride<String>,
    secrets: Option<Vec<String>>,
    mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    required_repos: Option<Vec<RepositoryRef>>,
    hooks: Option<Vec<HookSource>>,
    network_policy: FieldOverride<NetworkPolicy>,
    body: String,
    extensions: BTreeMap<String, serde_json::Value>,
}

fn parse_raw_worker(
    raw_md: &str,
    ctx: &str,
    allow_sparse_override: bool,
    same_source_alias: Option<&str>,
) -> DomainResult<RawWorker> {
    let (fm_str, body) = parse_frontmatter_markdown(raw_md)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let obj = parse_frontmatter_yaml_strict(&fm_str)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "extends",
            "params",
            "description",
            "workerRole",
            "spawnableBy",
            "model",
            "harness",
            "runner",
            "secrets",
            "mcpServers",
            "requiredRepos",
            "hooks",
            "networkPolicy",
        ],
        true,
        ctx,
    )?;

    if obj.contains_key("model") && obj.contains_key("harness") {
        return Err(DomainError::validation(format!(
            "{ctx}: 'model' and 'harness' are mutually exclusive"
        )));
    }
    if obj.contains_key("params") && !obj.contains_key("extends") && !allow_sparse_override {
        return Err(DomainError::validation(format!(
            "{ctx}: 'params' requires 'extends'"
        )));
    }

    let extends = match obj.get("extends") {
        None => None,
        Some(v) => Some(parse_shared_ref(
            v,
            true,
            false,
            false,
            same_source_alias,
            &format!("{ctx}.extends"),
        )?),
    };

    let mut params = BTreeMap::new();
    if let Some(pval) = obj.get("params") {
        let pmap = pval.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}.params: expected object, got {}",
                json_type_name(pval)
            ))
        })?;
        for (k, v) in pmap {
            if !is_non_empty_string(k) {
                return Err(DomainError::validation(format!(
                    "{ctx}.params: parameter name must be non-empty"
                )));
            }
            params.insert(
                k.clone(),
                parse_prompt_param(v, false, &format!("{ctx}.params.{k}"))?,
            );
        }
    }

    let description = match obj.get("description") {
        None => FieldOverride::Omitted,
        Some(serde_json::Value::Null) => FieldOverride::Null,
        Some(serde_json::Value::String(s)) => FieldOverride::Value(s.clone()),
        Some(other) => {
            return Err(DomainError::validation(format!(
                "{ctx}.description: expected string or null, got {}",
                json_type_name(other)
            )));
        }
    };

    let worker_role = match obj.get("workerRole") {
        None => FieldOverride::Omitted,
        Some(serde_json::Value::Null) => FieldOverride::Null,
        Some(serde_json::Value::String(s)) => FieldOverride::Value(WorkerRole::from_str_strict(
            s,
            &format!("{ctx}.workerRole"),
        )?),
        Some(other) => {
            return Err(DomainError::validation(format!(
                "{ctx}.workerRole: expected string or null, got {}",
                json_type_name(other)
            )));
        }
    };

    let spawnable_by = match obj.get("spawnableBy") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            true,
            0,
            &format!("{ctx}.spawnableBy"),
        )?),
    };

    let model = optional_nullable_non_empty_str(&obj, "model", ctx)?;
    let harness = match obj.get("harness") {
        None => None,
        Some(v) => Some(parse_harness_override(v, &format!("{ctx}.harness"))?),
    };
    let runner = optional_nullable_non_empty_str(&obj, "runner", ctx)?;
    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            false,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };
    let required_repos = match obj.get("requiredRepos") {
        None => None,
        Some(v) => Some(parse_required_repos(v, &format!("{ctx}.requiredRepos"))?),
    };
    let hooks = match obj.get("hooks") {
        None => None,
        Some(v) => Some(parse_hooks(v, &format!("{ctx}.hooks"))?),
    };
    let network_policy = parse_network_policy(&obj, "networkPolicy", ctx)?;

    Ok(RawWorker {
        extends,
        params,
        description,
        worker_role,
        spawnable_by,
        model,
        harness,
        runner,
        secrets,
        mcp_servers,
        required_repos,
        hooks,
        network_policy,
        body,
        extensions,
    })
}

// --- Raw Runner ---

#[derive(Debug, Clone)]
struct RawRunner {
    extends: Option<SharedRef>,
    description: FieldOverride<String>,
    setup_commands: Option<Vec<Option<String>>>,
    instance_shape: Option<InstanceShape>,
    capabilities: Option<RunnerCapabilities>,
    platform_present: bool,
    platform_os: Option<RunnerOs>,
    platform_arch: Option<RunnerArch>,
    platform_linux: Option<LinuxPlatformConfig>,
    platform_mac: Option<MacPlatformConfig>,
    platform_extensions: BTreeMap<String, serde_json::Value>,
    extensions: BTreeMap<String, serde_json::Value>,
}

fn parse_raw_runner(
    raw_yaml: &str,
    ctx: &str,
    allow_sparse_override: bool,
    same_source_alias: Option<&str>,
) -> DomainResult<RawRunner> {
    let obj = parse_yaml_mapping_strict(raw_yaml)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "extends",
            "description",
            "setupCommands",
            "instanceShape",
            "capabilities",
            "platform",
        ],
        true,
        ctx,
    )?;

    let extends = match obj.get("extends") {
        None => None,
        Some(v) => Some(parse_shared_ref(
            v,
            false,
            false,
            false,
            same_source_alias,
            &format!("{ctx}.extends"),
        )?),
    };
    let description = match obj.get("description") {
        None => FieldOverride::Omitted,
        Some(serde_json::Value::Null) => FieldOverride::Null,
        Some(serde_json::Value::String(s)) => FieldOverride::Value(s.clone()),
        Some(other) => {
            return Err(DomainError::validation(format!(
                "{ctx}.description: expected string or null, got {}",
                json_type_name(other)
            )));
        }
    };
    let setup_commands = match obj.get("setupCommands") {
        None => None,
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.setupCommands: expected array, got {}",
                    json_type_name(v)
                ))
            })?;
            let mut cmds = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                match item {
                    serde_json::Value::Null => cmds.push(None),
                    serde_json::Value::String(s) => cmds.push(Some(s.clone())),
                    other => {
                        return Err(DomainError::validation(format!(
                            "{ctx}.setupCommands[{i}]: expected string or null, got {}",
                            json_type_name(other)
                        )));
                    }
                }
            }
            Some(cmds)
        }
    };
    let instance_shape = match obj.get("instanceShape") {
        None => None,
        Some(v) => {
            let ictx = format!("{ctx}.instanceShape");
            let iobj = v.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ictx}: expected object, got {}",
                    json_type_name(v)
                ))
            })?;
            let iext = split_known_and_extensions(iobj, &["vcpus", "memoryGb"], true, &ictx)?;
            let vcpus = require_positive_int(iobj, "vcpus", &ictx)?;
            let memory_gb = require_positive_int(iobj, "memoryGb", &ictx)?;
            Some(InstanceShape {
                vcpus,
                memory_gb,
                extensions: iext,
            })
        }
    };
    let capabilities = match obj.get("capabilities") {
        None => None,
        Some(v) => {
            let cctx = format!("{ctx}.capabilities");
            let cobj = v.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{cctx}: expected object, got {}",
                    json_type_name(v)
                ))
            })?;
            let cext = split_known_and_extensions(cobj, &["computerUse"], true, &cctx)?;
            let computer_use = optional_bool(cobj, "computerUse", false, &cctx)?;
            Some(RunnerCapabilities {
                computer_use,
                extensions: cext,
            })
        }
    };

    let (
        platform_present,
        platform_os,
        platform_arch,
        platform_linux,
        platform_mac,
        platform_extensions,
    ) = match obj.get("platform") {
        None => (false, None, None, None, None, BTreeMap::new()),
        Some(v) => {
            let pctx = format!("{ctx}.platform");
            let pobj = v.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{pctx}: expected object, got {}",
                    json_type_name(v)
                ))
            })?;
            let pext =
                split_known_and_extensions(pobj, &["os", "arch", "linux", "mac"], true, &pctx)?;
            let os = match pobj.get("os") {
                None => None,
                Some(ov) => match ov.as_str() {
                    Some("linux") => Some(RunnerOs::Linux),
                    Some("macos") => Some(RunnerOs::Macos),
                    Some("windows") => Some(RunnerOs::Windows),
                    _ => {
                        return Err(DomainError::validation(format!(
                            "{pctx}.os: must be 'linux', 'macos', or 'windows'"
                        )));
                    }
                },
            };
            let arch = match pobj.get("arch") {
                None => None,
                Some(av) => match av.as_str() {
                    Some("x86_64") => Some(RunnerArch::X86_64),
                    Some("aarch64") => Some(RunnerArch::Aarch64),
                    _ => {
                        return Err(DomainError::validation(format!(
                            "{pctx}.arch: must be 'x86_64' or 'aarch64'"
                        )));
                    }
                },
            };
            let linux = match pobj.get("linux") {
                None => None,
                Some(lv) => {
                    let lctx = format!("{pctx}.linux");
                    let lobj = lv.as_object().ok_or_else(|| {
                        DomainError::validation(format!(
                            "{lctx}: expected object, got {}",
                            json_type_name(lv)
                        ))
                    })?;
                    let lext = split_known_and_extensions(
                        lobj,
                        &["dockerImage", "registryCredentialSecretName"],
                        true,
                        &lctx,
                    )?;
                    let docker_image =
                        require_non_empty_str(lobj, "dockerImage", &lctx)?.to_owned();
                    let registry_credential_secret_name =
                        optional_non_empty_str(lobj, "registryCredentialSecretName", &lctx)?
                            .map(ToOwned::to_owned);
                    Some(LinuxPlatformConfig {
                        docker_image,
                        registry_credential_secret_name,
                        extensions: lext,
                    })
                }
            };
            let mac = match pobj.get("mac") {
                None => None,
                Some(mv) => {
                    let mctx = format!("{pctx}.mac");
                    let mobj = mv.as_object().ok_or_else(|| {
                        DomainError::validation(format!(
                            "{mctx}: expected object, got {}",
                            json_type_name(mv)
                        ))
                    })?;
                    let mext = split_known_and_extensions(mobj, &["version"], true, &mctx)?;
                    let version =
                        optional_non_empty_str(mobj, "version", &mctx)?.map(ToOwned::to_owned);
                    Some(MacPlatformConfig {
                        version,
                        extensions: mext,
                    })
                }
            };
            (true, os, arch, linux, mac, pext)
        }
    };

    if extends.is_none() && !allow_sparse_override {
        validate_runner_platform_rules(
            platform_os.unwrap_or(RunnerOs::Linux),
            platform_linux.is_some(),
            platform_mac.is_some(),
            ctx,
        )?;
    }

    Ok(RawRunner {
        extends,
        description,
        setup_commands,
        instance_shape,
        capabilities,
        platform_present,
        platform_os,
        platform_arch,
        platform_linux,
        platform_mac,
        platform_extensions,
        extensions,
    })
}

fn validate_runner_platform_rules(
    os: RunnerOs,
    has_linux: bool,
    has_mac: bool,
    ctx: &str,
) -> DomainResult<()> {
    match os {
        RunnerOs::Linux => {
            if !has_linux {
                return Err(DomainError::validation(format!(
                    "{ctx}: linux runner requires platform.linux.dockerImage"
                )));
            }
            if has_mac {
                return Err(DomainError::validation(format!(
                    "{ctx}: linux runner must not declare platform.mac"
                )));
            }
        }
        RunnerOs::Macos => {
            if has_linux {
                return Err(DomainError::validation(format!(
                    "{ctx}: macos runner must not declare platform.linux"
                )));
            }
        }
        RunnerOs::Windows => {
            if has_linux || has_mac {
                return Err(DomainError::validation(format!(
                    "{ctx}: windows runner must not declare platform.linux or platform.mac"
                )));
            }
        }
    }
    Ok(())
}

fn require_positive_int(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> DomainResult<u32> {
    let val = obj
        .get(key)
        .ok_or_else(|| DomainError::validation(format!("{ctx}: missing required field '{key}'")))?;
    let n = val.as_u64().ok_or_else(|| {
        DomainError::validation(format!("{ctx}.{key}: expected positive integer"))
    })?;
    if n < 1 || n > u64::from(u32::MAX) {
        return Err(DomainError::validation(format!(
            "{ctx}.{key}: must be an integer >= 1"
        )));
    }
    Ok(n as u32)
}

// --- Raw Automation ---

#[derive(Debug, Clone)]
struct RawAutomation {
    extends: Option<SharedRef>,
    display_name: FieldOverride<String>,
    enabled: Option<bool>,
    worker: Option<String>,
    stage: Option<String>,
    model: FieldOverride<String>,
    harness: Option<HarnessOverride>,
    runner: FieldOverride<String>,
    secrets: Option<Vec<String>>,
    mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    required_repos: Option<Vec<RepositoryRef>>,
    triggers: Option<Vec<AutomationTrigger>>,
    body: String,
    extensions: BTreeMap<String, serde_json::Value>,
}

fn parse_raw_automation(
    raw_md: &str,
    ctx: &str,
    allow_sparse_override: bool,
    same_source_alias: Option<&str>,
) -> DomainResult<RawAutomation> {
    let (fm_str, body) = parse_frontmatter_markdown(raw_md)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let obj = parse_frontmatter_yaml_strict(&fm_str)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "extends",
            "displayName",
            "enabled",
            "worker",
            "stage",
            "model",
            "harness",
            "runner",
            "secrets",
            "mcpServers",
            "requiredRepos",
            "triggers",
        ],
        true,
        ctx,
    )?;

    if obj.contains_key("model") && obj.contains_key("harness") {
        return Err(DomainError::validation(format!(
            "{ctx}: 'model' and 'harness' are mutually exclusive"
        )));
    }

    let extends = match obj.get("extends") {
        None => None,
        Some(v) => Some(parse_shared_ref(
            v,
            false,
            false,
            false,
            same_source_alias,
            &format!("{ctx}.extends"),
        )?),
    };

    if obj.contains_key("stage") {
        for forbidden in [
            "worker",
            "model",
            "harness",
            "runner",
            "secrets",
            "mcpServers",
            "requiredRepos",
        ] {
            if obj.contains_key(forbidden) {
                return Err(DomainError::validation(format!(
                    "{ctx}: automation targeting 'stage' must not declare '{forbidden}'"
                )));
            }
        }
    }

    let triggers = match obj.get("triggers") {
        None => {
            if extends.is_none() && !allow_sparse_override {
                return Err(DomainError::validation(format!(
                    "{ctx}: 'triggers' is required unless 'extends' is declared"
                )));
            }
            None
        }
        Some(v) => Some(parse_automation_triggers(v, &format!("{ctx}.triggers"))?),
    };

    let display_name = optional_nullable_non_empty_str(&obj, "displayName", ctx)?;
    let enabled = optional_bool_tri(&obj, "enabled", ctx)?;
    let worker = optional_non_empty_str(&obj, "worker", ctx)?.map(ToOwned::to_owned);
    let stage = optional_non_empty_str(&obj, "stage", ctx)?.map(ToOwned::to_owned);
    let model = optional_nullable_non_empty_str(&obj, "model", ctx)?;
    let harness = match obj.get("harness") {
        None => None,
        Some(v) => Some(parse_harness_override(v, &format!("{ctx}.harness"))?),
    };
    let runner = optional_nullable_non_empty_str(&obj, "runner", ctx)?;
    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            false,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };
    let required_repos = match obj.get("requiredRepos") {
        None => None,
        Some(v) => Some(parse_required_repos(v, &format!("{ctx}.requiredRepos"))?),
    };

    Ok(RawAutomation {
        extends,
        display_name,
        enabled,
        worker,
        stage,
        model,
        harness,
        runner,
        secrets,
        mcp_servers,
        required_repos,
        triggers,
        body,
        extensions,
    })
}

fn parse_automation_triggers(
    val: &serde_json::Value,
    ctx: &str,
) -> DomainResult<Vec<AutomationTrigger>> {
    let arr = val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected array, got {}",
            json_type_name(val)
        ))
    })?;
    if arr.is_empty() {
        return Err(DomainError::validation(format!(
            "{ctx}: triggers must contain at least 1 entry"
        )));
    }
    let mut triggers = Vec::with_capacity(arr.len());
    let mut unnamed_schedule_count = 0usize;
    let mut seen_schedule_names = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let tctx = format!("{ctx}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{tctx}: expected object, got {}",
                json_type_name(item)
            ))
        })?;
        let extensions = split_known_and_extensions(
            obj,
            &["provider", "event", "filter", "schedule"],
            true,
            &tctx,
        )?;
        let provider = require_non_empty_str(obj, "provider", &tctx)?.to_owned();
        let event = require_non_empty_str(obj, "event", &tctx)?.to_owned();
        let filter = match obj.get("filter") {
            None => BTreeMap::new(),
            Some(serde_json::Value::Object(fmap)) => {
                fmap.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
            Some(other) => {
                return Err(DomainError::validation(format!(
                    "{tctx}.filter: expected object, got {}",
                    json_type_name(other)
                )));
            }
        };

        let is_schedule = provider == "schedule" && event == "cron_fired";
        let schedule = match obj.get("schedule") {
            None => {
                if is_schedule {
                    return Err(DomainError::validation(format!(
                        "{tctx}: schedule trigger (provider='schedule', event='cron_fired') requires 'schedule'"
                    )));
                }
                None
            }
            Some(sval) => {
                if !is_schedule {
                    return Err(DomainError::validation(format!(
                        "{tctx}: non-schedule trigger must not declare 'schedule'"
                    )));
                }
                let sctx = format!("{tctx}.schedule");
                let sobj = sval.as_object().ok_or_else(|| {
                    DomainError::validation(format!(
                        "{sctx}: expected object, got {}",
                        json_type_name(sval)
                    ))
                })?;
                let sext = split_known_and_extensions(sobj, &["name", "cron"], true, &sctx)?;
                let name = optional_text(sobj, "name", &sctx)?;
                match name.as_deref().map(str::trim) {
                    None | Some("") => {
                        unnamed_schedule_count += 1;
                        if unnamed_schedule_count > 1 {
                            return Err(DomainError::validation(format!(
                                "{ctx}: at most one inline schedule per automation may omit schedule.name"
                            )));
                        }
                    }
                    Some(trimmed_name) => {
                        if !seen_schedule_names.insert(trimmed_name.to_owned()) {
                            return Err(DomainError::validation(format!(
                                "{sctx}.name: duplicate inline schedule name '{trimmed_name}'"
                            )));
                        }
                    }
                }
                let cron = require_non_empty_str(sobj, "cron", &sctx)?.to_owned();
                if !is_valid_inline_cron(&cron) {
                    return Err(DomainError::validation(format!(
                        "{sctx}.cron: invalid cron expression '{cron}'"
                    )));
                }
                Some(InlineSchedule {
                    name,
                    cron,
                    extensions: sext,
                })
            }
        };

        triggers.push(AutomationTrigger {
            provider,
            event,
            filter,
            schedule,
            extensions,
        });
    }
    Ok(triggers)
}

// --- Webhook Parser ---

fn parse_webhook(name: &str, raw_yaml: &str) -> DomainResult<CompiledWebhook> {
    let ctx = format!("webhooks/{name}.yaml");
    let obj = parse_yaml_mapping_strict(raw_yaml)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "authMode",
            "signatureScheme",
            "secretName",
            "deliveryIdHeader",
            "enabled",
        ],
        true,
        &ctx,
    )?;

    let auth_mode = match obj.get("authMode") {
        None => WebhookAuthMode::Token,
        Some(v) => match v.as_str() {
            Some("token") => WebhookAuthMode::Token,
            Some("url-token") => WebhookAuthMode::UrlToken,
            Some("signature") => WebhookAuthMode::Signature,
            _ => {
                return Err(DomainError::validation(format!(
                    "{ctx}.authMode: must be 'token', 'url-token', or 'signature'"
                )));
            }
        },
    };
    let secret_name = require_non_empty_str(&obj, "secretName", &ctx)?.to_owned();
    let signature_scheme =
        optional_non_empty_str(&obj, "signatureScheme", &ctx)?.map(ToOwned::to_owned);
    match auth_mode {
        WebhookAuthMode::Signature if signature_scheme.is_none() => {
            return Err(DomainError::validation(format!(
                "{ctx}: 'signatureScheme' is required when authMode is 'signature'"
            )));
        }
        WebhookAuthMode::Token | WebhookAuthMode::UrlToken if signature_scheme.is_some() => {
            return Err(DomainError::validation(format!(
                "{ctx}: 'signatureScheme' is forbidden unless authMode is 'signature'"
            )));
        }
        _ => {}
    }

    let delivery_id_header = match optional_non_empty_str(&obj, "deliveryIdHeader", &ctx)? {
        None => None,
        Some(hdr) => {
            if !is_valid_http_header_name(hdr) {
                return Err(DomainError::validation(format!(
                    "{ctx}.deliveryIdHeader: '{hdr}' is not a valid HTTP header name"
                )));
            }
            if is_credential_bearing_header(hdr) {
                return Err(DomainError::validation(format!(
                    "{ctx}.deliveryIdHeader: '{hdr}' must not name a credential-bearing header"
                )));
            }
            Some(hdr.to_owned())
        }
    };

    let enabled = optional_bool(&obj, "enabled", true, &ctx)?;

    Ok(CompiledWebhook {
        name: name.to_owned(),
        auth_mode,
        signature_scheme,
        secret_name,
        delivery_id_header,
        enabled,
        extensions,
    })
}

// --- Raw Scorer ---

#[derive(Debug, Clone)]
struct RawScorer {
    extends: Option<SharedRef>,
    name: Option<String>,
    description: FieldOverride<String>,
    target: Option<ScorerTarget>,
    output: Option<String>,
    labels: Option<Vec<ScorerLabel>>,
    passing_score: Option<f64>,
    sampling_rate: Option<f64>,
    model: Option<String>,
    runner: FieldOverride<String>,
    secrets: Option<Vec<String>>,
    mcp_servers: Option<BTreeMap<String, McpServerEntry>>,
    body: String,
    extensions: BTreeMap<String, serde_json::Value>,
}

fn parse_raw_scorer(
    raw_md: &str,
    ctx: &str,
    allow_sparse_override: bool,
    same_source_alias: Option<&str>,
) -> DomainResult<RawScorer> {
    let (fm_str, body) = parse_frontmatter_markdown(raw_md)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let obj = parse_frontmatter_yaml_strict(&fm_str)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "extends",
            "name",
            "description",
            "workers",
            "stages",
            "scopeMode",
            "output",
            "labels",
            "passingScore",
            "samplingRate",
            "model",
            "runner",
            "secrets",
            "mcpServers",
        ],
        true,
        ctx,
    )?;

    let extends = match obj.get("extends") {
        None => None,
        Some(v) => Some(parse_shared_ref(
            v,
            false,
            false,
            false,
            same_source_alias,
            &format!("{ctx}.extends"),
        )?),
    };
    let name = if allow_sparse_override {
        optional_non_empty_str(&obj, "name", ctx)?.map(ToOwned::to_owned)
    } else {
        Some(require_non_empty_str(&obj, "name", ctx)?.to_owned())
    };
    let description = match obj.get("description") {
        None => FieldOverride::Omitted,
        Some(serde_json::Value::Null) => FieldOverride::Null,
        Some(serde_json::Value::String(s)) => FieldOverride::Value(s.clone()),
        Some(other) => {
            return Err(DomainError::validation(format!(
                "{ctx}.description: expected string or null, got {}",
                json_type_name(other)
            )));
        }
    };

    let has_workers = obj.contains_key("workers");
    let has_stages = obj.contains_key("stages");
    let has_scope_mode = obj.contains_key("scopeMode");
    let target_count =
        usize::from(has_workers) + usize::from(has_stages) + usize::from(has_scope_mode);
    if target_count > 1 {
        return Err(DomainError::validation(format!(
            "{ctx}: 'workers', 'stages', and 'scopeMode' are mutually exclusive"
        )));
    }
    if extends.is_none() && !allow_sparse_override && target_count == 0 {
        return Err(DomainError::validation(format!(
            "{ctx}: must declare exactly one of 'workers', 'stages', or 'scopeMode'"
        )));
    }

    let target = if let Some(wv) = obj.get("workers") {
        Some(ScorerTarget::Workers {
            workers: parse_string_array(wv, true, true, 1, &format!("{ctx}.workers"))?,
        })
    } else if let Some(sv) = obj.get("stages") {
        Some(ScorerTarget::Stages {
            stages: parse_string_array(sv, true, true, 1, &format!("{ctx}.stages"))?,
        })
    } else if let Some(smv) = obj.get("scopeMode") {
        if smv.as_str() != Some("task") {
            return Err(DomainError::validation(format!(
                "{ctx}.scopeMode: must be 'task'"
            )));
        }
        Some(ScorerTarget::Task)
    } else {
        None
    };

    let output = match obj.get("output") {
        None => None,
        Some(v) => {
            if v.as_str() != Some("classification") {
                return Err(DomainError::validation(format!(
                    "{ctx}.output: must be 'classification'"
                )));
            }
            Some("classification".to_owned())
        }
    };

    let labels = match obj.get("labels") {
        None => {
            if extends.is_none() && !allow_sparse_override {
                return Err(DomainError::validation(format!(
                    "{ctx}: 'labels' is required unless 'extends' is declared"
                )));
            }
            None
        }
        Some(v) => Some(parse_scorer_labels(v, &format!("{ctx}.labels"))?),
    };

    let passing_score = match obj.get("passingScore") {
        None => {
            if extends.is_none() && !allow_sparse_override {
                return Err(DomainError::validation(format!(
                    "{ctx}: 'passingScore' is required unless 'extends' is declared"
                )));
            }
            None
        }
        Some(v) => Some(parse_f64_in_range(
            v,
            0.0,
            1.0,
            &format!("{ctx}.passingScore"),
        )?),
    };

    let sampling_rate = match obj.get("samplingRate") {
        None => None,
        Some(v) => Some(parse_f64_in_range(
            v,
            0.0,
            100.0,
            &format!("{ctx}.samplingRate"),
        )?),
    };

    let model = optional_non_empty_str(&obj, "model", ctx)?.map(ToOwned::to_owned);
    let runner = optional_nullable_non_empty_str(&obj, "runner", ctx)?;
    let secrets = match obj.get("secrets") {
        None => None,
        Some(v) => Some(parse_string_array(
            v,
            true,
            false,
            0,
            &format!("{ctx}.secrets"),
        )?),
    };
    let mcp_servers = match obj.get("mcpServers") {
        None => None,
        Some(v) => Some(parse_mcp_servers(v, &format!("{ctx}.mcpServers"))?),
    };

    Ok(RawScorer {
        extends,
        name,
        description,
        target,
        output,
        labels,
        passing_score,
        sampling_rate,
        model,
        runner,
        secrets,
        mcp_servers,
        body,
        extensions,
    })
}

fn parse_f64_in_range(val: &serde_json::Value, min: f64, max: f64, ctx: &str) -> DomainResult<f64> {
    let n = val.as_f64().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected number, got {}",
            json_type_name(val)
        ))
    })?;
    if !n.is_finite() || n < min || n > max {
        return Err(DomainError::validation(format!(
            "{ctx}: value {n} must be in [{min}, {max}]"
        )));
    }
    Ok(n)
}

fn parse_scorer_labels(val: &serde_json::Value, ctx: &str) -> DomainResult<Vec<ScorerLabel>> {
    let arr = val.as_array().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected array, got {}",
            json_type_name(val)
        ))
    })?;
    if arr.len() < 2 {
        return Err(DomainError::validation(format!(
            "{ctx}: must contain at least 2 labels"
        )));
    }
    let mut labels = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let lctx = format!("{ctx}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{lctx}: expected object, got {}",
                json_type_name(item)
            ))
        })?;
        let extensions =
            split_known_and_extensions(obj, &["value", "score", "description"], true, &lctx)?;
        let value = require_non_empty_str(obj, "value", &lctx)?.to_owned();
        if !seen.insert(value.clone()) {
            return Err(DomainError::validation(format!(
                "{lctx}.value: duplicate scorer label '{value}'"
            )));
        }
        let score_val = obj.get("score").ok_or_else(|| {
            DomainError::validation(format!("{lctx}: missing required field 'score'"))
        })?;
        let score = parse_f64_in_range(score_val, 0.0, 1.0, &format!("{lctx}.score"))?;
        let description = optional_text(obj, "description", &lctx)?;
        labels.push(ScorerLabel {
            value,
            score,
            description,
            extensions,
        });
    }
    Ok(labels)
}

fn validate_scorer_label_partition(
    labels: &[ScorerLabel],
    passing_score: f64,
    ctx: &str,
) -> DomainResult<()> {
    if labels.len() < 2 {
        return Err(DomainError::validation(format!(
            "{ctx}: scorer must have at least 2 labels"
        )));
    }
    let has_pass = labels.iter().any(|l| l.score >= passing_score);
    let has_fail = labels.iter().any(|l| l.score < passing_score);
    if !has_pass || !has_fail {
        return Err(DomainError::validation(format!(
            "{ctx}: scorer labels must include at least one label with score >= passingScore ({passing_score}) and at least one with score < passingScore"
        )));
    }
    Ok(())
}

// --- Benchmark Suite & Task Parsers ---

fn parse_benchmark_task(
    slug: &str,
    raw_yaml: &str,
    ctx: &str,
) -> DomainResult<CompiledBenchmarkTask> {
    let obj = parse_yaml_mapping_strict(raw_yaml)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "title",
            "prompt",
            "successCriteria",
            "tags",
            "startingRepoRefs",
        ],
        true,
        ctx,
    )?;
    let title = require_non_empty_str(&obj, "title", ctx)?.to_owned();
    let prompt = require_non_empty_str(&obj, "prompt", ctx)?.to_owned();
    let success_criteria = require_non_empty_str(&obj, "successCriteria", ctx)?.to_owned();
    let tags = match obj.get("tags") {
        None => Vec::new(),
        Some(v) => parse_string_array(v, false, false, 0, &format!("{ctx}.tags"))?,
    };
    let starting_repo_refs = match obj.get("startingRepoRefs") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.startingRepoRefs: expected array, got {}",
                    json_type_name(v)
                ))
            })?;
            let mut refs = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let rctx = format!("{ctx}.startingRepoRefs[{idx}]");
                refs.push(parse_starting_repo_ref(item, &rctx)?);
            }
            refs
        }
    };
    Ok(CompiledBenchmarkTask {
        slug: slug.to_owned(),
        title,
        prompt,
        success_criteria,
        tags,
        starting_repo_refs,
        extensions,
    })
}

fn parse_starting_repo_ref(val: &serde_json::Value, ctx: &str) -> DomainResult<StartingRepoRef> {
    match val {
        serde_json::Value::String(s) => {
            if !repo_ref_shorthand_re().is_match(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}: invalid startingRepoRef shorthand '{s}'; expected '<host>:<owner>/<repo>@<40-hex-sha>'"
                )));
            }
            let (host, rest) = s
                .split_once(':')
                .ok_or_else(|| DomainError::validation(format!("{ctx}: missing ':'")))?;
            let (owner_repo, sha) = rest
                .rsplit_once('@')
                .ok_or_else(|| DomainError::validation(format!("{ctx}: missing '@'")))?;
            let (owner, repo) = owner_repo
                .rsplit_once('/')
                .ok_or_else(|| DomainError::validation(format!("{ctx}: missing '/'")))?;
            Ok(StartingRepoRef {
                code_forge: host.to_owned(),
                owner: owner.to_owned(),
                repo: repo.to_owned(),
                commit_sha: sha.to_owned(),
                extensions: BTreeMap::new(),
            })
        }
        serde_json::Value::Object(obj) => {
            let extensions =
                split_known_and_extensions(obj, &["codeForge", "owner", "repo", "ref"], true, ctx)?;
            let code_forge = require_non_empty_str(obj, "codeForge", ctx)?.to_owned();
            let owner = require_non_empty_str(obj, "owner", ctx)?.to_owned();
            if !repo_owner_re().is_match(&owner) {
                return Err(DomainError::validation(format!(
                    "{ctx}.owner: invalid owner '{owner}'"
                )));
            }
            let repo = require_non_empty_str(obj, "repo", ctx)?.to_owned();
            if !repo_name_re().is_match(&repo) {
                return Err(DomainError::validation(format!(
                    "{ctx}.repo: invalid repo '{repo}'"
                )));
            }
            let commit_sha = require_non_empty_str(obj, "ref", ctx)?.to_owned();
            if !is_hex_sha40(&commit_sha) {
                return Err(DomainError::validation(format!(
                    "{ctx}.ref: must be a 40-character hexadecimal commit SHA, got '{commit_sha}'"
                )));
            }
            Ok(StartingRepoRef {
                code_forge,
                owner,
                repo,
                commit_sha,
                extensions,
            })
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: expected shorthand string or structured object, got {}",
            json_type_name(other)
        ))),
    }
}

fn parse_benchmark_suite(
    slug: &str,
    raw_yaml: &str,
    task_files: &BTreeMap<String, String>,
) -> DomainResult<CompiledBenchmarkSuite> {
    let ctx = format!("benchmarks/{slug}/suite.yaml");
    let obj = parse_yaml_mapping_strict(raw_yaml)
        .map_err(|e| DomainError::validation(format!("{ctx}: {}", e.message)))?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "name",
            "description",
            "worker",
            "stage",
            "scopeMode",
            "correctnessScorer",
            "configurations",
            "tasks",
        ],
        true,
        &ctx,
    )?;

    let name = require_non_empty_str(&obj, "name", &ctx)?.to_owned();
    let description = optional_text(&obj, "description", &ctx)?;

    let has_worker = obj.contains_key("worker");
    let has_stage = obj.contains_key("stage");
    let has_scope = obj.contains_key("scopeMode");
    if usize::from(has_worker) + usize::from(has_stage) + usize::from(has_scope) != 1 {
        return Err(DomainError::validation(format!(
            "{ctx}: must declare exactly one of 'worker', 'stage', or 'scopeMode'"
        )));
    }
    let target = if has_worker {
        BenchmarkTarget::Worker {
            worker: require_non_empty_str(&obj, "worker", &ctx)?.to_owned(),
        }
    } else if has_stage {
        BenchmarkTarget::Stage {
            stage: require_non_empty_str(&obj, "stage", &ctx)?.to_owned(),
        }
    } else {
        if obj.get("scopeMode").and_then(|v| v.as_str()) != Some("task") {
            return Err(DomainError::validation(format!(
                "{ctx}.scopeMode: must be 'task'"
            )));
        }
        BenchmarkTarget::Task
    };

    let correctness_scorer = match obj.get("correctnessScorer") {
        None => None,
        Some(v) => {
            let csctx = format!("{ctx}.correctnessScorer");
            let csobj = v.as_object().ok_or_else(|| {
                DomainError::validation(format!(
                    "{csctx}: expected object, got {}",
                    json_type_name(v)
                ))
            })?;
            let csext = split_known_and_extensions(csobj, &["runner", "model"], true, &csctx)?;
            Some(BenchmarkCorrectnessScorer {
                runner: optional_non_empty_str(csobj, "runner", &csctx)?.map(ToOwned::to_owned),
                model: optional_non_empty_str(csobj, "model", &csctx)?.map(ToOwned::to_owned),
                extensions: csext,
            })
        }
    };

    let configurations = match obj.get("configurations") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.configurations: expected array, got {}",
                    json_type_name(v)
                ))
            })?;
            if arr.is_empty() {
                return Err(DomainError::validation(format!(
                    "{ctx}.configurations: must contain at least 1 entry when declared"
                )));
            }
            let mut configs = Vec::with_capacity(arr.len());
            let mut seen_names = BTreeSet::new();
            for (idx, item) in arr.iter().enumerate() {
                let cctx = format!("{ctx}.configurations[{idx}]");
                let cobj = item.as_object().ok_or_else(|| {
                    DomainError::validation(format!(
                        "{cctx}: expected object, got {}",
                        json_type_name(item)
                    ))
                })?;
                let cext = split_known_and_extensions(cobj, &["name", "workers"], true, &cctx)?;
                let cname = require_non_empty_str(cobj, "name", &cctx)?.to_owned();
                if !seen_names.insert(cname.clone()) {
                    return Err(DomainError::validation(format!(
                        "{cctx}.name: duplicate configuration name '{cname}'"
                    )));
                }
                let mut woverrides = Vec::new();
                if let Some(wv) = cobj.get("workers") {
                    let warr = wv.as_array().ok_or_else(|| {
                        DomainError::validation(format!(
                            "{cctx}.workers: expected array, got {}",
                            json_type_name(wv)
                        ))
                    })?;
                    for (wi, witem) in warr.iter().enumerate() {
                        let wctx = format!("{cctx}.workers[{wi}]");
                        let wobj = witem.as_object().ok_or_else(|| {
                            DomainError::validation(format!(
                                "{wctx}: expected object, got {}",
                                json_type_name(witem)
                            ))
                        })?;
                        let wext = split_known_and_extensions(
                            wobj,
                            &["worker", "model", "harness"],
                            true,
                            &wctx,
                        )?;
                        let wname = require_non_empty_str(wobj, "worker", &wctx)?.to_owned();
                        let has_model = wobj.contains_key("model");
                        let has_harness = wobj.contains_key("harness");
                        if has_model == has_harness {
                            return Err(DomainError::validation(format!(
                                "{wctx}: must declare exactly one of 'model' or 'harness'"
                            )));
                        }
                        let model = if has_model {
                            Some(require_non_empty_str(wobj, "model", &wctx)?.to_owned())
                        } else {
                            None
                        };
                        let harness = if let Some(hv) = wobj.get("harness") {
                            let hctx = format!("{wctx}.harness");
                            let hobj = hv.as_object().ok_or_else(|| {
                                DomainError::validation(format!(
                                    "{hctx}: expected object, got {}",
                                    json_type_name(hv)
                                ))
                            })?;
                            let hext = split_known_and_extensions(
                                hobj,
                                &["type", "model", "auth"],
                                true,
                                &hctx,
                            )?;
                            let htype = require_non_empty_str(hobj, "type", &hctx)?.to_owned();
                            let hmodel = require_non_empty_str(hobj, "model", &hctx)?.to_owned();
                            let auth = match parse_harness_auth_override(hobj, "auth", &hctx)? {
                                FieldOverride::Value(a) => Some(a),
                                FieldOverride::Omitted | FieldOverride::Null => None,
                            };
                            Some(BenchmarkHarnessOverride {
                                harness_type: htype,
                                model: hmodel,
                                auth,
                                extensions: hext,
                            })
                        } else {
                            None
                        };
                        woverrides.push(BenchmarkWorkerOverride {
                            worker: wname,
                            model,
                            harness,
                            extensions: wext,
                        });
                    }
                }
                configs.push(BenchmarkConfiguration {
                    name: cname,
                    workers: woverrides,
                    extensions: cext,
                });
            }
            configs
        }
    };

    let tasks = obj.get("tasks").ok_or_else(|| {
        DomainError::validation(format!("{ctx}.tasks: expected at least one benchmark task"))
    })?;
    let task_order = parse_string_array(tasks, true, true, 1, &format!("{ctx}.tasks"))?;

    let declared_set: BTreeSet<&str> = task_order.iter().map(String::as_str).collect();
    let file_set: BTreeSet<&str> = task_files.keys().map(String::as_str).collect();
    for slug_item in &declared_set {
        if !file_set.contains(slug_item) {
            return Err(DomainError::validation(format!(
                "{ctx}.tasks: declared task '{slug_item}' has no matching file 'benchmarks/{slug}/tasks/{slug_item}.yaml'"
            )));
        }
    }
    for file_slug in &file_set {
        if !declared_set.contains(file_slug) {
            return Err(DomainError::validation(format!(
                "{ctx}.tasks: task file 'benchmarks/{slug}/tasks/{file_slug}.yaml' is not listed in suite.yaml tasks"
            )));
        }
    }

    let mut tasks = BTreeMap::new();
    for task_slug in &task_order {
        if let Some(raw_task) = task_files.get(task_slug) {
            let tctx = format!("benchmarks/{slug}/tasks/{task_slug}.yaml");
            tasks.insert(
                task_slug.clone(),
                parse_benchmark_task(task_slug, raw_task, &tctx)?,
            );
        }
    }

    Ok(CompiledBenchmarkSuite {
        slug: slug.to_owned(),
        name,
        description,
        target,
        correctness_scorer,
        configurations,
        task_order,
        tasks,
        extensions,
    })
}

// =============================================================================
// 9. Blueprint Expansion & Graph Verification (Order-Preserving Gates)
// =============================================================================

#[derive(Debug, Clone, Default)]
struct BlueprintCustomizations {
    params: BTreeMap<String, BTreeMap<String, PromptParamValue>>,
    staffing: BTreeMap<String, String>,
    workers: BTreeMap<String, String>,
    /// Stage -> ordered list of `(gate_name, Option<GatePatch>)` preserving YAML declaration order!
    gate_overrides: BTreeMap<String, Vec<(String, Option<GatePatch>)>>,
}

#[derive(Debug, Clone)]
struct GatePatch {
    when: Option<String>,
    prompt: Option<String>,
    outputs: Option<String>,
}

fn parse_blueprint_customizations(
    ordered_bp: &OrderedYaml,
    ctx: &str,
) -> DomainResult<BlueprintCustomizations> {
    let mut out = BlueprintCustomizations::default();

    if let Some(pval) = ordered_bp.map_get("params") {
        let pjson = pval.to_json();
        let pmap = pjson.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}.params: expected object, got {}",
                pval.type_name()
            ))
        })?;
        for (stage_name, stage_params_val) in pmap {
            if !is_valid_blueprint_stage_name(stage_name) {
                return Err(DomainError::validation(format!(
                    "{ctx}.params: invalid stage name '{stage_name}'"
                )));
            }
            let sp_map = stage_params_val.as_object().ok_or_else(|| {
                DomainError::validation(format!("{ctx}.params.{stage_name}: expected object"))
            })?;
            let mut inner = BTreeMap::new();
            for (param_name, param_val) in sp_map {
                if !is_non_empty_string(param_name) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.params.{stage_name}: parameter name must be non-empty"
                    )));
                }
                inner.insert(
                    param_name.clone(),
                    parse_prompt_param(
                        param_val,
                        true,
                        &format!("{ctx}.params.{stage_name}.{param_name}"),
                    )?,
                );
            }
            out.params.insert(stage_name.clone(), inner);
        }
    }

    if let Some(sval) = ordered_bp.map_get("staffing") {
        let sjson = sval.to_json();
        let smap = sjson
            .as_object()
            .ok_or_else(|| DomainError::validation(format!("{ctx}.staffing: expected object")))?;
        for (k, v) in smap {
            if k != "foreman" && !is_valid_blueprint_stage_name(k) {
                return Err(DomainError::validation(format!(
                    "{ctx}.staffing: invalid key '{k}'"
                )));
            }
            let worker_ref = v.as_str().ok_or_else(|| {
                DomainError::validation(format!("{ctx}.staffing.{k}: expected string"))
            })?;
            if !is_non_empty_string(worker_ref) {
                return Err(DomainError::validation(format!(
                    "{ctx}.staffing.{k}: worker name must be non-empty"
                )));
            }
            out.staffing.insert(k.clone(), worker_ref.to_owned());
        }
    }

    if let Some(wval) = ordered_bp.map_get("workers") {
        let wjson = wval.to_json();
        let wmap = wjson
            .as_object()
            .ok_or_else(|| DomainError::validation(format!("{ctx}.workers: expected object")))?;
        for (k, v) in wmap {
            if !warp_worker_name_re().is_match(k) && !is_shared_plain_name(k) {
                return Err(DomainError::validation(format!(
                    "{ctx}.workers: invalid shared worker key '{k}'"
                )));
            }
            let repl = v.as_str().ok_or_else(|| {
                DomainError::validation(format!("{ctx}.workers.{k}: expected string"))
            })?;
            if !is_non_empty_string(repl) || !blueprint_worker_replacement_re().is_match(repl) {
                return Err(DomainError::validation(format!(
                    "{ctx}.workers.{k}: invalid replacement worker '{repl}'"
                )));
            }
            out.workers.insert(k.clone(), repl.to_owned());
        }
    }

    if let Some(gval) = ordered_bp.map_get("gateOverrides") {
        let gmap = gval.as_map().ok_or_else(|| {
            DomainError::validation(format!("{ctx}.gateOverrides: expected object"))
        })?;
        for (stage_name, stage_gates_ordered) in gmap {
            if !is_valid_blueprint_stage_name(stage_name) {
                return Err(DomainError::validation(format!(
                    "{ctx}.gateOverrides: invalid stage name '{stage_name}'"
                )));
            }
            let sg_entries = stage_gates_ordered.as_map().ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.gateOverrides.{stage_name}: expected object"
                ))
            })?;
            let mut inner = Vec::with_capacity(sg_entries.len());
            for (gate_name, patch_ordered) in sg_entries {
                if !is_valid_gate_override_name(gate_name) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.gateOverrides.{stage_name}: invalid gate name '{gate_name}'"
                    )));
                }
                let gctx = format!("{ctx}.gateOverrides.{stage_name}.{gate_name}");
                let patch_val = patch_ordered.to_json();
                match patch_val {
                    serde_json::Value::Null => {
                        inner.push((gate_name.clone(), None));
                    }
                    serde_json::Value::Object(pobj) => {
                        // Strictly forbid ^x- on blueprintImportGateOverrides gate patch object!
                        let _ = split_known_and_extensions(
                            &pobj,
                            &["when", "prompt", "outputs"],
                            false,
                            &gctx,
                        )?;
                        let when = match pobj.get("when") {
                            None => None,
                            Some(serde_json::Value::String(s)) => Some(s.clone()),
                            Some(other) => {
                                return Err(DomainError::validation(format!(
                                    "{gctx}.when: expected string, got {}",
                                    json_type_name(other)
                                )));
                            }
                        };
                        let prompt =
                            optional_non_empty_str(&pobj, "prompt", &gctx)?.map(ToOwned::to_owned);
                        let outputs =
                            optional_non_empty_str(&pobj, "outputs", &gctx)?.map(ToOwned::to_owned);
                        inner.push((
                            gate_name.clone(),
                            Some(GatePatch {
                                when,
                                prompt,
                                outputs,
                            }),
                        ));
                    }
                    other => {
                        return Err(DomainError::validation(format!(
                            "{gctx}: expected patch object or null, got {}",
                            json_type_name(&other)
                        )));
                    }
                }
            }
            out.gate_overrides.insert(stage_name.clone(), inner);
        }
    }

    Ok(out)
}

fn parse_blueprint_edges(
    val: &serde_json::Value,
    ctx: &str,
) -> DomainResult<Vec<CompiledBlueprintEdge>> {
    match val {
        serde_json::Value::String(s) => {
            if !is_non_empty_string(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}: target stage name must be non-empty"
                )));
            }
            Ok(vec![CompiledBlueprintEdge {
                target_stage: s.clone(),
                when: None,
                extensions: BTreeMap::new(),
            }])
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                return Err(DomainError::validation(format!(
                    "{ctx}: conditional edges array must contain at least 1 edge"
                )));
            }
            let mut edges = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let ectx = format!("{ctx}[{idx}]");
                let obj = item.as_object().ok_or_else(|| {
                    DomainError::validation(format!(
                        "{ectx}: expected object, got {}",
                        json_type_name(item)
                    ))
                })?;
                let extensions = split_known_and_extensions(obj, &["stage", "when"], true, &ectx)?;
                let stage = require_non_empty_str(obj, "stage", &ectx)?.to_owned();
                let when = require_non_empty_str(obj, "when", &ectx)?.to_owned();
                edges.push(CompiledBlueprintEdge {
                    target_stage: stage,
                    when: Some(when),
                    extensions,
                });
            }
            Ok(edges)
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: expected stage name string or array of edges, got {}",
            json_type_name(other)
        ))),
    }
}

/// Parses blueprint stage gates preserving EXACT YAML declaration order!
fn parse_blueprint_gates_ordered(
    ordered_gates: &OrderedYaml,
    ctx: &str,
) -> DomainResult<Vec<CompiledGate>> {
    let entries = ordered_gates.as_map().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            ordered_gates.type_name()
        ))
    })?;
    if entries.is_empty() {
        return Err(DomainError::validation(format!(
            "{ctx}: gates must contain at least 1 gate when declared"
        )));
    }
    let mut gates = Vec::with_capacity(entries.len());
    for (gname, gval_ordered) in entries {
        if !is_non_empty_string(gname) || gname.contains(':') {
            return Err(DomainError::validation(format!(
                "{ctx}: gate name must be non-empty and cannot contain ':'"
            )));
        }
        let gctx = format!("{ctx}.{gname}");
        let gjson = gval_ordered.to_json();
        let gobj = gjson.as_object().ok_or_else(|| {
            DomainError::validation(format!(
                "{gctx}: expected object, got {}",
                gval_ordered.type_name()
            ))
        })?;
        let extensions =
            split_known_and_extensions(gobj, &["when", "prompt", "outputs"], true, &gctx)?;
        let when = optional_non_empty_str(gobj, "when", &gctx)?.map(ToOwned::to_owned);
        let prompt = require_non_empty_str(gobj, "prompt", &gctx)?.to_owned();
        let outputs = require_non_empty_str(gobj, "outputs", &gctx)?.to_owned();
        gates.push(CompiledGate {
            name: gname.clone(),
            when,
            prompt,
            outputs,
            extensions,
        });
    }
    Ok(gates)
}

fn collect_scope_stage_kinds(
    scope: &CompiledScope,
    all_stages: &mut BTreeSet<String>,
    leaf_stages: &mut BTreeSet<String>,
) {
    for (sname, stage) in &scope.stages {
        all_stages.insert(sname.clone());
        match &stage.body {
            CompiledStageBody::Leaf { .. } => {
                leaf_stages.insert(sname.clone());
            }
            CompiledStageBody::Scope(sub) => {
                collect_scope_stage_kinds(sub, all_stages, leaf_stages);
            }
        }
    }
}

fn apply_blueprint_customizations(
    scope: &mut CompiledScope,
    customs: &BlueprintCustomizations,
    worker_extends_origins: &BTreeMap<String, BTreeSet<String>>,
    imported_source_alias: Option<&str>,
    ctx: &str,
) -> DomainResult<()> {
    // Validate customization keys against imported graph stages BEFORE applying!
    let mut all_imported_stages = BTreeSet::new();
    let mut leaf_imported_stages = BTreeSet::new();
    collect_scope_stage_kinds(scope, &mut all_imported_stages, &mut leaf_imported_stages);

    for stage_key in customs.params.keys() {
        if !all_imported_stages.contains(stage_key) {
            return Err(DomainError::validation(format!(
                "{ctx}.params.{stage_key}: stage '{stage_key}' does not exist in imported blueprint"
            )));
        }
        if !leaf_imported_stages.contains(stage_key) {
            return Err(DomainError::validation(format!(
                "{ctx}.params.{stage_key}: params may only target leaf stages, not nested scope '{stage_key}'"
            )));
        }
    }
    for stage_key in customs.staffing.keys() {
        if stage_key != "foreman" && !all_imported_stages.contains(stage_key) {
            return Err(DomainError::validation(format!(
                "{ctx}.staffing.{stage_key}: stage '{stage_key}' does not exist in imported blueprint"
            )));
        }
    }
    for stage_key in customs.gate_overrides.keys() {
        if !all_imported_stages.contains(stage_key) {
            return Err(DomainError::validation(format!(
                "{ctx}.gateOverrides.{stage_key}: stage '{stage_key}' does not exist in imported blueprint"
            )));
        }
    }

    // Validate `workers.<shared-worker-name>: <replacement>` replacement local worker actually
    // extends that shared worker component (SPEC §5.3)!
    for (shared_wkey, repl_worker) in &customs.workers {
        // Direct `<alias>/<name>` replacement is allowed without local extends check;
        // a local worker name must extend `shared_wkey` (directly or transitively).
        if parse_shared_import_ref(repl_worker).is_none() {
            let expected_matches: BTreeSet<String> = {
                let mut s = BTreeSet::new();
                if let Some(alias) = imported_source_alias {
                    if !shared_wkey.contains('/') {
                        s.insert(format!("{alias}/{shared_wkey}"));
                        s.insert(format!("@{alias}/{shared_wkey}"));
                    } else {
                        s.insert(shared_wkey.clone());
                        s.insert(canonicalize_component_key(shared_wkey));
                    }
                } else {
                    s.insert(shared_wkey.clone());
                }
                s
            };
            let origins = worker_extends_origins.get(repl_worker);
            let extends_match =
                origins.is_some_and(|set| set.iter().any(|orig| expected_matches.contains(orig)));
            if !extends_match {
                return Err(DomainError::validation(format!(
                    "{ctx}.workers.{shared_wkey}: replacement local worker '{repl_worker}' must extend '{shared_wkey}'"
                )));
            }
        }
    }

    // 1. Apply staffing.foreman on the root of this imported scope
    if let Some(new_foreman) = customs.staffing.get("foreman") {
        scope.worker = new_foreman.clone();
    }
    if let Some(repl) = lookup_worker_replacement(&scope.worker, &customs.workers) {
        scope.worker = repl.to_owned();
    }

    // 2. Apply staffing, workers, params, gateOverrides recursively to stages
    apply_customizations_to_stages(scope, customs, ctx)
}

fn lookup_worker_replacement<'a>(
    worker: &str,
    replacements: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    if let Some(r) = replacements.get(worker) {
        return Some(r.as_str());
    }
    if let Some((unversioned, _)) = worker.split_once('@')
        && let Some(r) = replacements.get(unversioned)
    {
        return Some(r.as_str());
    }
    if let Some((_, plain)) = worker.split_once('/')
        && let Some(r) = replacements.get(plain)
    {
        return Some(r.as_str());
    }
    None
}

fn apply_customizations_to_stages(
    scope: &mut CompiledScope,
    customs: &BlueprintCustomizations,
    ctx: &str,
) -> DomainResult<()> {
    for (stage_name, stage) in &mut scope.stages {
        if let Some(staffed) = customs.staffing.get(stage_name) {
            stage.worker = staffed.clone();
        }
        if let Some(repl) = lookup_worker_replacement(&stage.worker, &customs.workers) {
            stage.worker = repl.to_owned();
        }
        if let Some(gate_patches) = customs.gate_overrides.get(stage_name) {
            for (gate_name, patch_opt) in gate_patches {
                match patch_opt {
                    None => {
                        stage.gates.retain(|g| &g.name != gate_name);
                    }
                    Some(patch) => {
                        if let Some(existing) =
                            stage.gates.iter_mut().find(|g| &g.name == gate_name)
                        {
                            // Updating an existing gate preserves its declared position!
                            if let Some(w) = &patch.when {
                                existing.when = if w.is_empty() { None } else { Some(w.clone()) };
                            }
                            if let Some(p) = &patch.prompt {
                                existing.prompt = p.clone();
                            }
                            if let Some(o) = &patch.outputs {
                                existing.outputs = o.clone();
                            }
                        } else {
                            let prompt = patch.prompt.clone().ok_or_else(|| {
                                DomainError::validation(format!(
                                    "{ctx}.gateOverrides.{stage_name}.{gate_name}: adding a new gate requires both 'prompt' and 'outputs'"
                                ))
                            })?;
                            let outputs = patch.outputs.clone().ok_or_else(|| {
                                DomainError::validation(format!(
                                    "{ctx}.gateOverrides.{stage_name}.{gate_name}: adding a new gate requires both 'prompt' and 'outputs'"
                                ))
                            })?;
                            let when = patch.when.as_ref().filter(|w| !w.is_empty()).cloned();
                            // Appending a new gate appends in declared override order!
                            stage.gates.push(CompiledGate {
                                name: gate_name.clone(),
                                when,
                                prompt,
                                outputs,
                                extensions: BTreeMap::new(),
                            });
                        }
                    }
                }
            }
        }
        match &mut stage.body {
            CompiledStageBody::Leaf { params, .. } => {
                if let Some(stage_params) = customs.params.get(stage_name) {
                    for (pk, pv) in stage_params {
                        params.insert(pk.clone(), pv.clone());
                    }
                }
            }
            CompiledStageBody::Scope(sub) => {
                if let Some(staffed) = customs.staffing.get(stage_name) {
                    sub.worker = staffed.clone();
                }
                if let Some(repl) = lookup_worker_replacement(&sub.worker, &customs.workers) {
                    sub.worker = repl.to_owned();
                }
                apply_customizations_to_stages(sub, customs, ctx)?;
            }
        }
    }
    Ok(())
}

// =============================================================================
// 10. Shared-Source Sub-Bundle & Component Selection
// =============================================================================

#[derive(Debug, Clone)]
struct LoadedImportSource {
    alias: String,
    manifest: ImportManifest,
    files: BTreeMap<String, String>,
    exports: Option<ComponentExportsManifest>,
    // Compilation is synchronous. Only portable exports need to record
    // selected files, including inherited dependencies and imported prompts.
    consumed: Option<std::cell::RefCell<BTreeSet<String>>>,
    // Many components can extend one shared base. Parse each file once.
    workers: ParsedFiles<RawWorker>,
    automations: ParsedFiles<RawAutomation>,
    scorers: ParsedFiles<RawScorer>,
    runners: ParsedFiles<RawRunner>,
    // Matching every include pattern is slow. Do it once per kind.
    selections: std::cell::RefCell<BTreeMap<SharedKind, Rc<BTreeSet<String>>>>,
}

type ParsedFiles<T> = std::cell::RefCell<BTreeMap<String, Rc<T>>>;

fn parse_once<T>(
    files: &ParsedFiles<T>,
    path: &str,
    parse: impl FnOnce() -> DomainResult<T>,
) -> DomainResult<Rc<T>> {
    if let Some(parsed) = files.borrow().get(path) {
        return Ok(Rc::clone(parsed));
    }
    let parsed = Rc::new(parse()?);
    files
        .borrow_mut()
        .insert(path.to_owned(), Rc::clone(&parsed));
    Ok(parsed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SharedKind {
    Blueprints,
    Workers,
    Settings,
    Runners,
    Automations,
    Scorers,
    Routers,
}

impl LoadedImportSource {
    fn selection(&self, kind: SharedKind) -> Rc<BTreeSet<String>> {
        let known = self.selections.borrow().get(&kind).cloned();
        known.unwrap_or_else(|| {
            let names = Rc::new(self.selected_names(kind, &self.discover_kind_names(kind)));
            self.selections.borrow_mut().insert(kind, Rc::clone(&names));
            names
        })
    }

    fn raw_runner(&self, path: &str, content: &str) -> DomainResult<Rc<RawRunner>> {
        parse_once(&self.runners, path, || {
            let ctx = format!("@{}/{path}", self.alias);
            parse_raw_runner(content, &ctx, false, Some(&self.alias))
        })
    }

    fn selected_names(&self, kind: SharedKind, available: &BTreeSet<String>) -> BTreeSet<String> {
        let mut included = BTreeSet::new();
        if let Some(exports) = &self.exports {
            for bname in &self.manifest.bundles {
                if let Some(bundle_spec) = exports.bundles.get(bname) {
                    let list = match kind {
                        SharedKind::Blueprints => &bundle_spec.blueprints,
                        SharedKind::Workers => &bundle_spec.workers,
                        SharedKind::Settings => &bundle_spec.settings,
                        SharedKind::Runners => &bundle_spec.runners,
                        SharedKind::Automations => &bundle_spec.automations,
                        SharedKind::Scorers => &bundle_spec.scorers,
                        SharedKind::Routers => &bundle_spec.routers,
                    };
                    for pat in list {
                        for cand in available {
                            if glob_match(pat, cand) {
                                included.insert(cand.clone());
                            }
                        }
                    }
                }
            }
        }

        let selector = match kind {
            SharedKind::Blueprints => self.manifest.blueprints.as_ref(),
            SharedKind::Workers => self.manifest.workers.as_ref(),
            SharedKind::Settings => self.manifest.settings.as_ref(),
            SharedKind::Runners => self.manifest.runners.as_ref(),
            SharedKind::Automations => self.manifest.automations.as_ref(),
            SharedKind::Scorers => self.manifest.scorers.as_ref(),
            SharedKind::Routers => self.manifest.routers.as_ref(),
        };
        if let Some(sel) = selector {
            for pat in &sel.include {
                for cand in available {
                    if glob_match(pat, cand) {
                        included.insert(cand.clone());
                    }
                }
            }
            for pat in &sel.exclude {
                included.retain(|cand| !glob_match(pat, cand));
            }
        }
        included
    }

    /// Selects skills matching by frontmatter `name`, relative skill directory path,
    /// or full `skills/<dir>/SKILL.md` path with full glob + `[...]` support.
    fn selected_skills(&self) -> DomainResult<Vec<CompiledSkill>> {
        let mut candidates = Vec::new();
        for (path, content) in &self.files {
            if let Some(rest) = path.strip_prefix("skills/")
                && let Some(rel_dir) = rest.strip_suffix("/SKILL.md")
            {
                let skill = parse_ofs_skill(&format!("@{}/{path}", self.alias), content, false)?;
                candidates.push((rel_dir.to_owned(), path.clone(), skill));
            }
        }

        let matches_pattern =
            |pat: &str, rel_dir: &str, full_path: &str, skill_name: &str| -> bool {
                glob_match(pat, skill_name)
                    || glob_match(pat, rel_dir)
                    || glob_match(pat, full_path)
            };

        let mut include_pats: Vec<&str> = Vec::new();
        if let Some(exports) = &self.exports {
            for bname in &self.manifest.bundles {
                if let Some(bundle_spec) = exports.bundles.get(bname) {
                    for pat in &bundle_spec.skills {
                        include_pats.push(pat.as_str());
                    }
                }
            }
        }
        if let Some(sel) = &self.manifest.skills {
            for pat in &sel.include {
                include_pats.push(pat.as_str());
            }
        }
        let exclude_pats: Vec<&str> = self
            .manifest
            .skills
            .as_ref()
            .map(|s| s.exclude.iter().map(String::as_str).collect())
            .unwrap_or_default();

        let mut out = Vec::new();
        for (rel_dir, full_path, skill) in candidates {
            let inc = include_pats
                .iter()
                .any(|pat| matches_pattern(pat, &rel_dir, &full_path, &skill.name));
            let exc = exclude_pats
                .iter()
                .any(|pat| matches_pattern(pat, &rel_dir, &full_path, &skill.name));
            if inc && !exc {
                out.push(skill);
            }
        }
        Ok(out)
    }

    /// A shared package cannot know which alias a consumer gives it. A bare name in its files
    /// means the consumer's own component if there is one, otherwise the one in this source.
    fn qualify(
        &self,
        name: &mut String,
        local_files: &BTreeMap<String, String>,
        path_of: impl Fn(&str) -> String,
    ) {
        if name.contains('/') {
            return;
        }
        let path = path_of(name);
        if !local_files.contains_key(&path) && self.files.contains_key(&path) {
            *name = format!("{}/{name}", self.alias);
        }
    }

    fn qualify_worker(&self, name: &mut String, local_files: &BTreeMap<String, String>) {
        self.qualify(name, local_files, |n| format!("workers/{n}/worker.md"));
    }

    fn qualify_runner(
        &self,
        runner: &mut FieldOverride<String>,
        local_files: &BTreeMap<String, String>,
    ) {
        if let FieldOverride::Value(name) = runner {
            self.qualify(name, local_files, |n| format!("runners/{n}.yaml"));
        }
    }

    fn raw_worker(
        &self,
        path: &str,
        content: &str,
        local_files: &BTreeMap<String, String>,
    ) -> DomainResult<Rc<RawWorker>> {
        parse_once(&self.workers, path, || {
            let ctx = format!("@{}/{path}", self.alias);
            let mut raw = parse_raw_worker(content, &ctx, false, Some(&self.alias))?;
            self.qualify_runner(&mut raw.runner, local_files);
            for caller in raw.spawnable_by.iter_mut().flatten() {
                self.qualify_worker(caller, local_files);
            }
            Ok(raw)
        })
    }

    fn raw_automation(
        &self,
        path: &str,
        content: &str,
        local_files: &BTreeMap<String, String>,
    ) -> DomainResult<Rc<RawAutomation>> {
        parse_once(&self.automations, path, || {
            let ctx = format!("@{}/{path}", self.alias);
            let mut raw = parse_raw_automation(content, &ctx, false, Some(&self.alias))?;
            self.qualify_runner(&mut raw.runner, local_files);
            if let Some(worker) = &mut raw.worker {
                self.qualify_worker(worker, local_files);
            }
            Ok(raw)
        })
    }

    fn raw_scorer(
        &self,
        path: &str,
        content: &str,
        local_files: &BTreeMap<String, String>,
    ) -> DomainResult<Rc<RawScorer>> {
        parse_once(&self.scorers, path, || {
            let ctx = format!("@{}/{path}", self.alias);
            let mut raw = parse_raw_scorer(content, &ctx, false, Some(&self.alias))?;
            self.qualify_runner(&mut raw.runner, local_files);
            if let Some(ScorerTarget::Workers { workers }) = &mut raw.target {
                for worker in workers {
                    self.qualify_worker(worker, local_files);
                }
            }
            Ok(raw)
        })
    }

    fn has_any_selection_filters(&self, kind: SharedKind) -> bool {
        let has_sel = match kind {
            SharedKind::Blueprints => self.manifest.blueprints.is_some(),
            SharedKind::Workers => self.manifest.workers.is_some(),
            SharedKind::Settings => self.manifest.settings.is_some(),
            SharedKind::Runners => self.manifest.runners.is_some(),
            SharedKind::Automations => self.manifest.automations.is_some(),
            SharedKind::Scorers => self.manifest.scorers.is_some(),
            SharedKind::Routers => self.manifest.routers.is_some(),
        };
        has_sel || !self.manifest.bundles.is_empty()
    }

    fn check_selected(&self, kind: SharedKind, name: &str, ctx: &str) -> DomainResult<()> {
        if self.has_any_selection_filters(kind) && !self.selection(kind).contains(name) {
            return Err(DomainError::validation(format!(
                "{ctx}: shared component '{}/{name}' is not selected by imports/{}",
                self.alias, self.alias
            )));
        }
        Ok(())
    }

    fn discover_kind_names(&self, kind: SharedKind) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for path in self.files.keys() {
            match kind {
                SharedKind::Workers => {
                    if let Some(rest) = path.strip_prefix("workers/")
                        && let Some(name) = rest.strip_suffix("/worker.md")
                        && !name.contains('/')
                    {
                        names.insert(name.to_owned());
                    }
                }
                SharedKind::Runners => {
                    if let Some(rest) = path.strip_prefix("runners/")
                        && let Some(name) = rest.strip_suffix(".yaml")
                        && !name.contains('/')
                    {
                        names.insert(name.to_owned());
                    }
                }
                SharedKind::Scorers => {
                    if let Some(rest) = path.strip_prefix("scorers/")
                        && let Some(name) = rest.strip_suffix("/scorer.md")
                        && !name.contains('/')
                    {
                        names.insert(name.to_owned());
                    }
                }
                SharedKind::Automations => {
                    if let Some(rest) = path.strip_prefix("automations/")
                        && let Some(name) = rest.strip_suffix("/automation.md")
                        && !name.contains('/')
                    {
                        names.insert(name.to_owned());
                    }
                }
                SharedKind::Settings => {
                    if let Some(rest) = path.strip_prefix("settings/")
                        && let Some(name) = rest.strip_suffix(".yaml")
                        && !name.contains('/')
                    {
                        names.insert(name.to_owned());
                    }
                }
                SharedKind::Blueprints => {
                    if let Some(rest) = path.strip_prefix("blueprints/") {
                        if let Some(name) = rest.strip_suffix(".yaml")
                            && !name.contains('/')
                        {
                            names.insert(name.to_owned());
                        } else if let Some(name) = rest.strip_suffix(".yml")
                            && !name.contains('/')
                        {
                            names.insert(name.to_owned());
                        } else if let Some(name) = rest.strip_suffix("/blueprint.yaml")
                            && !name.contains('/')
                        {
                            names.insert(name.to_owned());
                        }
                    }
                }
                SharedKind::Routers => {
                    if let Some(rest) = path.strip_prefix("routers/")
                        && let Some(name) = rest.strip_suffix(".yaml")
                        && !name.contains('/')
                    {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
        names
    }
}

fn extract_subpath_files(
    files: &BTreeMap<String, String>,
    subpath: Option<&str>,
) -> BTreeMap<String, String> {
    let Some(prefix_raw) = subpath else {
        return files.clone();
    };
    let prefix = format!("{}/", prefix_raw.trim_end_matches('/'));
    let mut out = BTreeMap::new();
    for (k, v) in files {
        if let Some(stripped) = k.strip_prefix(&prefix) {
            out.insert(stripped.to_owned(), v.clone());
        }
    }
    out
}

/// Tracks direct `<alias>/<name>` references authored across Factory files so that
/// even if a local object extends `<alias>/<name>`, the standalone `@<alias>/<name>`
/// is still materialized when referenced directly (SPEC §4.1).
#[derive(Debug, Default)]
struct DirectReferenceIndex {
    workers: BTreeSet<String>,
    runners: BTreeSet<String>,
    prompt_files: BTreeSet<String>,
}

fn collect_direct_references_in_blueprint(bp: &OrderedYaml, refs: &mut DirectReferenceIndex) {
    if let Some(entries) = bp.as_map() {
        for (k, v) in entries {
            match k.as_str() {
                "worker" => {
                    if let OrderedYaml::String(w) = v
                        && parse_shared_import_ref(w).is_some()
                    {
                        refs.workers.insert(canonicalize_component_key(w));
                    }
                }
                "prompt" => {
                    if let Some(OrderedYaml::String(path)) = v.map_get("file") {
                        refs.prompt_files.insert(path.clone());
                    }
                }
                "staffing" | "workers" => {
                    if let Some(sub) = v.as_map() {
                        for (_, sv) in sub {
                            if let OrderedYaml::String(w) = sv
                                && parse_shared_import_ref(w).is_some()
                            {
                                refs.workers.insert(canonicalize_component_key(w));
                            }
                        }
                    }
                }
                "stages" => {
                    if let Some(stages) = v.as_map() {
                        for (_, stage_val) in stages {
                            collect_direct_references_in_blueprint(stage_val, refs);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn scan_direct_references(
    bundle: &OpenFactoryBundle,
    worker_defaults: &WorkerDefaults,
    scorer_defaults: &ScorerDefaults,
    raw_blueprint: Option<&OrderedYaml>,
) -> DirectReferenceIndex {
    let mut refs = DirectReferenceIndex::default();
    if let FieldOverride::Value(r) = &worker_defaults.runner
        && parse_shared_import_ref(r).is_some()
    {
        refs.runners.insert(canonicalize_component_key(r));
    }
    if let FieldOverride::Value(r) = &scorer_defaults.runner
        && parse_shared_import_ref(r).is_some()
    {
        refs.runners.insert(canonicalize_component_key(r));
    }
    if let Some(bp) = raw_blueprint {
        collect_direct_references_in_blueprint(bp, &mut refs);
    }
    for (path, content) in &bundle.files {
        if path.starts_with("workers/") && path.ends_with("/worker.md") {
            if let Ok((fm, _)) = parse_frontmatter_markdown(content)
                && let Ok(obj) = parse_frontmatter_yaml_strict(&fm)
            {
                if let Some(r) = obj.get("runner").and_then(|v| v.as_str())
                    && parse_shared_import_ref(r).is_some()
                {
                    refs.runners.insert(canonicalize_component_key(r));
                }
                if let Some(arr) = obj.get("spawnableBy").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(w) = item.as_str()
                            && parse_shared_import_ref(w).is_some()
                        {
                            refs.workers.insert(canonicalize_component_key(w));
                        }
                    }
                }
            }
        } else if path.starts_with("automations/") && path.ends_with("/automation.md") {
            if let Ok((fm, _)) = parse_frontmatter_markdown(content)
                && let Ok(obj) = parse_frontmatter_yaml_strict(&fm)
            {
                if let Some(w) = obj.get("worker").and_then(|v| v.as_str())
                    && parse_shared_import_ref(w).is_some()
                {
                    refs.workers.insert(canonicalize_component_key(w));
                }
                if let Some(r) = obj.get("runner").and_then(|v| v.as_str())
                    && parse_shared_import_ref(r).is_some()
                {
                    refs.runners.insert(canonicalize_component_key(r));
                }
            }
        } else if path.starts_with("scorers/") && path.ends_with("/scorer.md") {
            if let Ok((fm, _)) = parse_frontmatter_markdown(content)
                && let Ok(obj) = parse_frontmatter_yaml_strict(&fm)
            {
                if let Some(arr) = obj.get("workers").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(w) = item.as_str()
                            && parse_shared_import_ref(w).is_some()
                        {
                            refs.workers.insert(canonicalize_component_key(w));
                        }
                    }
                }
                if let Some(r) = obj.get("runner").and_then(|v| v.as_str())
                    && parse_shared_import_ref(r).is_some()
                {
                    refs.runners.insert(canonicalize_component_key(r));
                }
            }
        } else if path.starts_with("benchmarks/")
            && path.ends_with("/suite.yaml")
            && let Ok(obj) = parse_yaml_mapping_strict(content)
        {
            if let Some(w) = obj.get("worker").and_then(|v| v.as_str())
                && parse_shared_import_ref(w).is_some()
            {
                refs.workers.insert(canonicalize_component_key(w));
            }
            if let Some(r) = obj
                .get("correctnessScorer")
                .and_then(|v| v.get("runner"))
                .and_then(|v| v.as_str())
                && parse_shared_import_ref(r).is_some()
            {
                refs.runners.insert(canonicalize_component_key(r));
            }
            if let Some(cfgs) = obj.get("configurations").and_then(|v| v.as_array()) {
                for cfg in cfgs {
                    if let Some(ws) = cfg.get("workers").and_then(|v| v.as_array()) {
                        for wo in ws {
                            if let Some(w) = wo.get("worker").and_then(|v| v.as_str())
                                && parse_shared_import_ref(w).is_some()
                            {
                                refs.workers.insert(canonicalize_component_key(w));
                            }
                        }
                    }
                }
            }
        }
    }
    refs
}

/// The parts of a component that name other components. `None` means inherited.
struct ComponentReferences {
    extends: Option<SharedRef>,
    runner: Option<String>,
    workers: Option<Vec<String>>,
}

fn own_value(field: &FieldOverride<String>) -> Option<String> {
    match field {
        FieldOverride::Value(value) => Some(value.clone()),
        FieldOverride::Omitted | FieldOverride::Null => None,
    }
}

impl From<&RawWorker> for ComponentReferences {
    fn from(raw: &RawWorker) -> Self {
        Self {
            extends: raw.extends.clone(),
            runner: own_value(&raw.runner),
            workers: raw.spawnable_by.clone(),
        }
    }
}

impl From<&RawAutomation> for ComponentReferences {
    fn from(raw: &RawAutomation) -> Self {
        let workers = raw.worker.iter().cloned().collect();
        Self {
            extends: raw.extends.clone(),
            runner: own_value(&raw.runner),
            workers: (raw.worker.is_some() || raw.stage.is_some()).then_some(workers),
        }
    }
}

impl From<&RawScorer> for ComponentReferences {
    fn from(raw: &RawScorer) -> Self {
        Self {
            extends: raw.extends.clone(),
            runner: own_value(&raw.runner),
            workers: raw.target.as_ref().map(|target| match target {
                ScorerTarget::Workers { workers } => workers.clone(),
                ScorerTarget::Stages { .. } | ScorerTarget::Task => Vec::new(),
            }),
        }
    }
}

impl LoadedImportSource {
    fn references(
        &self,
        kind: SharedKind,
        name: &str,
        local_files: &BTreeMap<String, String>,
    ) -> Option<ComponentReferences> {
        let path = component_path(kind, name)?;
        let content = self.files.get(&path)?;
        match kind {
            SharedKind::Workers => self
                .raw_worker(&path, content, local_files)
                .ok()
                .map(|raw| (&*raw).into()),
            SharedKind::Automations => self
                .raw_automation(&path, content, local_files)
                .ok()
                .map(|raw| (&*raw).into()),
            SharedKind::Scorers => self
                .raw_scorer(&path, content, local_files)
                .ok()
                .map(|raw| (&*raw).into()),
            _ => None,
        }
    }
}

fn component_path(kind: SharedKind, name: &str) -> Option<String> {
    match kind {
        SharedKind::Workers => Some(format!("workers/{name}/worker.md")),
        SharedKind::Automations => Some(format!("automations/{name}/automation.md")),
        SharedKind::Scorers => Some(format!("scorers/{name}/scorer.md")),
        _ => None,
    }
}

fn local_references(kind: SharedKind, path: &str, content: &str) -> Option<ComponentReferences> {
    let overrides = path.contains("/@");
    match kind {
        SharedKind::Workers => parse_raw_worker(content, path, overrides, None)
            .ok()
            .map(|raw| (&raw).into()),
        SharedKind::Automations => parse_raw_automation(content, path, overrides, None)
            .ok()
            .map(|raw| (&raw).into()),
        SharedKind::Scorers => parse_raw_scorer(content, path, overrides, None)
            .ok()
            .map(|raw| (&raw).into()),
        _ => None,
    }
}

/// Shared components can name each other. A shared component that a local one extends is only
/// compiled when something else names it, so these references count too. Follow only names that
/// stay in effect: a base that a local component replaces may not be valid on its own.
fn collect_shared_references(
    bundle: &OpenFactoryBundle,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    refs: &mut DirectReferenceIndex,
) {
    let files = &bundle.files;
    let find = |kind, key: &str| {
        let (alias, name) = key.strip_prefix('@')?.split_once('/')?;
        loaded_sources.get(alias)?.references(kind, name, files)
    };
    // Record what one component names, including through its bases, and return those bases.
    let follow = |kind, first: ComponentReferences, refs: &mut DirectReferenceIndex| {
        let mut bases = BTreeSet::new();
        let (mut runner, mut workers) = (None, None);
        let mut next = Some(first);
        while let Some(current) = next.take() {
            runner = runner.or(current.runner);
            workers = workers.or(current.workers);
            if let Some(SharedRef::Import { alias, name }) = current.extends {
                let key = format!("@{alias}/{name}");
                if bases.insert(key.clone()) {
                    next = find(kind, &key);
                }
            }
        }
        let shared = |name: &String| parse_shared_import_ref(name).is_some();
        refs.runners.extend(
            runner
                .iter()
                .filter(|name| shared(name))
                .map(|name| canonicalize_component_key(name)),
        );
        refs.workers.extend(
            workers
                .iter()
                .flatten()
                .filter(|name| shared(name))
                .map(|name| canonicalize_component_key(name)),
        );
        bases
    };

    let mut extended_workers = BTreeSet::new();
    for kind in [
        SharedKind::Automations,
        SharedKind::Scorers,
        SharedKind::Workers,
    ] {
        let mut extended = BTreeSet::new();
        let mut selected = BTreeSet::new();
        for src in loaded_sources.values() {
            let names = src.selection(kind);
            selected.extend(names.iter().map(|name| format!("@{}/{name}", src.alias)));
        }
        for (path, content) in files {
            let Some(name) = component_name(kind, path) else {
                continue;
            };
            let Some(mut own) = local_references(kind, path, content) else {
                continue;
            };
            if let Some((alias, base)) = name.strip_prefix('@').and_then(|n| n.split_once('/')) {
                // An override changes the shared component in place.
                own.extends = Some(SharedRef::Import {
                    alias: alias.to_owned(),
                    name: base.to_owned(),
                });
                follow(kind, own, refs);
                selected.remove(name);
            } else {
                extended.extend(follow(kind, own, refs));
            }
        }
        for key in selected.difference(&extended) {
            if let Some(own) = find(kind, key) {
                follow(kind, own, refs);
            }
        }
        if matches!(kind, SharedKind::Workers) {
            extended_workers = selected.intersection(&extended).cloned().collect();
        }
    }
    // Compiling a worker because it is named can bring in the workers that it names.
    while let Some(key) = extended_workers
        .iter()
        .find(|key| refs.workers.contains(*key))
        .cloned()
    {
        extended_workers.remove(&key);
        if let Some(own) = find(SharedKind::Workers, &key) {
            follow(SharedKind::Workers, own, refs);
        }
    }
}

fn component_name(kind: SharedKind, path: &str) -> Option<&str> {
    let (prefix, suffix) = match kind {
        SharedKind::Workers => ("workers/", "/worker.md"),
        SharedKind::Automations => ("automations/", "/automation.md"),
        SharedKind::Scorers => ("scorers/", "/scorer.md"),
        _ => return None,
    };
    let name = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    (name.starts_with('@') || !name.contains('/')).then_some(name)
}

// =============================================================================
// 11. Skills Discovery
// =============================================================================

fn parse_ofs_skill(path: &str, raw_md: &str, worker_scoped: bool) -> DomainResult<CompiledSkill> {
    let (fm_str, body) = parse_frontmatter_markdown(raw_md)
        .map_err(|e| DomainError::validation(format!("{path}: {}", e.message)))?;
    let obj = parse_frontmatter_yaml_strict(&fm_str)
        .map_err(|e| DomainError::validation(format!("{path}: {}", e.message)))?;
    let dir_name = path
        .strip_suffix("/SKILL.md")
        .and_then(|p| p.rsplit('/').next())
        .unwrap_or("unnamed-skill");
    let name = match optional_non_empty_str(&obj, "name", path)? {
        Some(n) => n.to_owned(),
        None => dir_name.to_owned(),
    };
    let description = optional_text(&obj, "description", path)?;
    Ok(CompiledSkill {
        name,
        description,
        source_path: path.to_owned(),
        body,
        worker_scoped,
    })
}

/// Two skills with one name cannot both apply in a scope. Keeping either would drop the other
/// without a trace.
fn insert_unique_skill(
    skills: &mut BTreeMap<String, CompiledSkill>,
    skill: CompiledSkill,
) -> DomainResult<()> {
    if let Some(previous) = skills.get(&skill.name) {
        return Err(DomainError::validation(format!(
            "{}: duplicate skill name '{}', already declared by {}",
            skill.source_path, skill.name, previous.source_path
        )));
    }
    skills.insert(skill.name.clone(), skill);
    Ok(())
}

fn discover_factory_skills(
    files: &BTreeMap<String, String>,
) -> DomainResult<BTreeMap<String, CompiledSkill>> {
    let mut skills = BTreeMap::new();
    for (path, content) in files {
        if path.starts_with("skills/") && path.ends_with("/SKILL.md") {
            insert_unique_skill(&mut skills, parse_ofs_skill(path, content, false)?)?;
        }
    }
    Ok(skills)
}

fn discover_worker_skills(
    files: &BTreeMap<String, String>,
    worker_name: &str,
    path_prefix_display: Option<&str>,
) -> DomainResult<BTreeMap<String, CompiledSkill>> {
    let prefix = format!("workers/{worker_name}/skills/");
    let mut skills = BTreeMap::new();
    for (path, content) in files {
        if path.starts_with(&prefix) && path.ends_with("/SKILL.md") {
            let display = match path_prefix_display {
                Some(p) => format!("{p}/{path}"),
                None => path.clone(),
            };
            insert_unique_skill(&mut skills, parse_ofs_skill(&display, content, true)?)?;
        }
    }
    Ok(skills)
}

// =============================================================================
// 12. Inheritance & Merge Helpers
// =============================================================================

fn merge_harness_overrides(base: &HarnessOverride, overlay: &HarnessOverride) -> HarnessOverride {
    let type_changed = match (&overlay.harness_type, &base.harness_type) {
        (FieldOverride::Value(new_t), FieldOverride::Value(old_t)) => new_t != old_t,
        (FieldOverride::Value(_), _) => true,
        _ => false,
    };
    let harness_type = match &overlay.harness_type {
        FieldOverride::Value(t) => FieldOverride::Value(t.clone()),
        FieldOverride::Omitted | FieldOverride::Null => base.harness_type.clone(),
    };
    let model = if type_changed {
        overlay.model.clone()
    } else {
        match &overlay.model {
            FieldOverride::Value(m) => FieldOverride::Value(m.clone()),
            FieldOverride::Omitted | FieldOverride::Null => base.model.clone(),
        }
    };
    let reasoning_level = if type_changed {
        overlay.reasoning_level.clone()
    } else {
        match &overlay.reasoning_level {
            FieldOverride::Omitted => base.reasoning_level.clone(),
            FieldOverride::Null => FieldOverride::Null,
            FieldOverride::Value(s) => FieldOverride::Value(s.clone()),
        }
    };
    let auth = if type_changed {
        overlay.auth.clone()
    } else {
        match &overlay.auth {
            FieldOverride::Omitted => base.auth.clone(),
            FieldOverride::Null => FieldOverride::Null,
            FieldOverride::Value(a) => FieldOverride::Value(a.clone()),
        }
    };
    let mut extensions = if type_changed {
        BTreeMap::new()
    } else {
        base.extensions.clone()
    };
    for (k, v) in &overlay.extensions {
        extensions.insert(k.clone(), v.clone());
    }
    HarnessOverride {
        harness_type,
        model,
        reasoning_level,
        auth,
        extensions,
    }
}

fn merge_execution_selection(
    base: Option<ExecutionSelection>,
    model_override: &FieldOverride<String>,
    harness_override: Option<&HarnessOverride>,
    ctx: &str,
) -> DomainResult<Option<ExecutionSelection>> {
    if let FieldOverride::Value(m) = model_override {
        return Ok(Some(ExecutionSelection::Model { model: m.clone() }));
    }

    if let Some(hov) = harness_override {
        let base_harness = match base {
            Some(ExecutionSelection::Harness(h)) => Some(h),
            _ => None,
        };
        let type_changed = match (&hov.harness_type, &base_harness) {
            (FieldOverride::Value(new_t), Some(bh)) => new_t != &bh.harness_type,
            (FieldOverride::Value(_), None) => true,
            _ => false,
        };

        let effective_type = match &hov.harness_type {
            FieldOverride::Value(t) => t.clone(),
            FieldOverride::Omitted | FieldOverride::Null => base_harness
                .as_ref()
                .map(|b| b.harness_type.clone())
                .ok_or_else(|| {
                    DomainError::validation(format!(
                        "{ctx}.harness: cannot inherit harness.type because no parent harness is defined"
                    ))
                })?,
        };

        let inherited = if type_changed { None } else { base_harness };

        let effective_model = match &hov.model {
            FieldOverride::Value(m) => m.clone(),
            FieldOverride::Omitted | FieldOverride::Null => inherited
                .as_ref()
                .map(|b| b.model.clone())
                .unwrap_or_default(),
        };

        let effective_reasoning = match &hov.reasoning_level {
            FieldOverride::Omitted => inherited.as_ref().and_then(|b| b.reasoning_level.clone()),
            FieldOverride::Null => None,
            FieldOverride::Value(s) if s.is_empty() => None,
            FieldOverride::Value(s) => Some(s.clone()),
        };

        let effective_auth = match &hov.auth {
            FieldOverride::Omitted => inherited.as_ref().and_then(|b| b.auth.clone()),
            FieldOverride::Null => None,
            FieldOverride::Value(a) => Some(a.clone()),
        };

        let mut extensions = inherited
            .as_ref()
            .map(|b| b.extensions.clone())
            .unwrap_or_default();
        for (k, v) in &hov.extensions {
            extensions.insert(k.clone(), v.clone());
        }

        return Ok(Some(ExecutionSelection::Harness(CompiledHarness {
            harness_type: effective_type,
            model: effective_model,
            reasoning_level: effective_reasoning,
            auth: effective_auth,
            extensions,
        })));
    }

    Ok(base)
}

fn validate_repo_ref_in_factory(
    manifest: &FactoryManifest,
    rref: &RepositoryRef,
    ctx: &str,
) -> DomainResult<()> {
    let single_forge = (manifest.code_forges.len() == 1).then(|| manifest.code_forges[0].as_str());
    let matches: Vec<&RepositorySpec> = manifest
        .repositories
        .iter()
        .filter(|repo| {
            if repo.owner != rref.owner || repo.name != rref.name {
                return false;
            }
            match &rref.code_forge {
                Some(req_forge) => {
                    let repo_forge = repo.code_forge.as_deref().or(single_forge);
                    repo_forge == Some(req_forge.as_str())
                }
                None => true,
            }
        })
        .collect();

    match matches.len() {
        0 => Err(DomainError::validation(format!(
            "{ctx}: repository '{}/{}' is not declared in factory.yaml repositories",
            rref.owner, rref.name
        ))),
        1 => Ok(()),
        _ => Err(DomainError::validation(format!(
            "{ctx}: repository '{}/{}' matches multiple forges in factory.yaml; specify 'codeForge' to disambiguate",
            rref.owner, rref.name
        ))),
    }
}

// =============================================================================
// 13. Full Open Factory Compiler (`compile_open_factory`)
// =============================================================================

/// Measures each component as it is attached, so an oversized factory is rejected after at most
/// one component too many.
#[derive(Default)]
struct CompiledContentBudget {
    used: usize,
}

impl CompiledContentBudget {
    fn charge(&mut self, component: &impl Serialize, ctx: &str) -> DomainResult<()> {
        serde_json::to_writer(self, component).map_err(|e| {
            if e.is_io() {
                DomainError::validation(format!(
                    "{ctx}: compiled factory content exceeds maximum of {MAX_OFS_COMPILED_BYTES} bytes (every worker, stage, runner, automation and scorer counts its own copy of shared skills, prompts and defaults)"
                ))
            } else {
                DomainError::internal(format!("{ctx}: failed to measure component: {e}"))
            }
        })
    }
}

impl std::io::Write for CompiledContentBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.used = self.used.saturating_add(bytes.len());
        if self.used > MAX_OFS_COMPILED_BYTES {
            return Err(std::io::ErrorKind::QuotaExceeded.into());
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compiles, resolves shared components, validates all OFS v0.2.0 schema & cross-file
/// invariants, and computes a deterministic SHA-256 `effective_hash` for an Open Factory bundle.
pub fn compile_open_factory(bundle: &OpenFactoryBundle) -> DomainResult<CompiledOpenFactory> {
    compile_factory(bundle, None)
}

fn compile_factory(
    bundle: &OpenFactoryBundle,
    inputs: Option<&mut ExecutionInputs>,
) -> DomainResult<CompiledOpenFactory> {
    let mut bundle_budget = BundleValidationBudget::default();
    validate_bundle_recursive(bundle, "bundle", 0, &mut bundle_budget)?;

    // 1. Parse required `factory.yaml`
    let factory_raw = bundle.files.get("factory.yaml").ok_or_else(|| {
        DomainError::validation("Factory bundle is missing required root file 'factory.yaml'")
    })?;
    let (manifest, raw_blueprint) = parse_factory_manifest(factory_raw)?;

    // 2. Discover and parse `imports/<alias>.yaml` / `.yml`
    let mut imports = BTreeMap::new();
    let mut loaded_sources: BTreeMap<String, LoadedImportSource> = BTreeMap::new();
    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("imports/") {
            if rest.contains('/') {
                return Err(DomainError::validation(format!(
                    "{path}: import files must reside directly under 'imports/'"
                )));
            }
            let alias = if let Some(stem) = rest.strip_suffix(".yaml") {
                stem
            } else if let Some(stem) = rest.strip_suffix(".yml") {
                stem
            } else {
                continue;
            };
            if imports.contains_key(alias) {
                return Err(DomainError::validation(format!(
                    "imports/{alias}: duplicate import file (both .yaml and .yml exist)"
                )));
            }
            let imp = parse_import_manifest(alias, content)?;
            if manifest.code_forges.len() > 1 && imp.source.code_forge.is_none() {
                return Err(DomainError::validation(format!(
                    "imports/{alias}: source.codeForge is required when factory.yaml declares multiple codeForges"
                )));
            }
            if let Some(src_bundle) = bundle.imported_sources.get(alias) {
                let sub_files = extract_subpath_files(&src_bundle.files, imp.path.as_deref());
                let exports = match sub_files.get("warp-factory-component-exports.yaml") {
                    Some(raw_exp) => Some(parse_component_exports_manifest(
                        raw_exp,
                        &format!("imported_sources[{alias}]/warp-factory-component-exports.yaml"),
                    )?),
                    None => None,
                };
                if !imp.bundles.is_empty() {
                    let exp = exports.as_ref().ok_or_else(|| {
                        DomainError::validation(format!(
                            "imports/{alias}: declares bundles {:?} but imported source lacks 'warp-factory-component-exports.yaml'",
                            imp.bundles
                        ))
                    })?;
                    for bname in &imp.bundles {
                        if !exp.bundles.contains_key(bname) {
                            return Err(DomainError::validation(format!(
                                "imports/{alias}: bundle '{bname}' is not declared in export manifest"
                            )));
                        }
                    }
                }
                loaded_sources.insert(
                    alias.to_owned(),
                    LoadedImportSource {
                        alias: alias.to_owned(),
                        manifest: imp.clone(),
                        files: sub_files,
                        exports,
                        consumed: inputs.is_some().then(Default::default),
                        workers: ParsedFiles::default(),
                        automations: ParsedFiles::default(),
                        scorers: ParsedFiles::default(),
                        runners: ParsedFiles::default(),
                        selections: Default::default(),
                    },
                );
            }
            imports.insert(alias.to_owned(), imp);
        }
    }

    // 3. Resolve `factory.yaml` -> `extends` shared settings blocks (detecting cycles)
    let mut effective_secrets = Vec::new();
    let mut effective_mcp_servers = BTreeMap::new();
    let mut effective_factory_hooks = Vec::new();
    let mut effective_network_policy = None;
    let mut effective_cloud_providers = None;
    let mut effective_integrations = Vec::new();
    let mut effective_worker_defaults = WorkerDefaults::default();
    let mut effective_scorer_defaults = ScorerDefaults::default();

    let mut settings = SettingsChain {
        imports: &imports,
        loaded_sources: &loaded_sources,
        local_files: &bundle.files,
        visiting: BTreeSet::new(),
        heights: BTreeMap::new(),
        blocks: Vec::new(),
    };
    for settings_ref in manifest.extends.iter().rev() {
        let Some((alias, sname)) = parse_shared_settings_import_ref(settings_ref) else {
            return Err(DomainError::validation(format!(
                "factory.yaml.extends: invalid settings ref '{settings_ref}'"
            )));
        };
        settings.visit(alias, sname)?;
    }
    for block in settings.blocks.iter().rev() {
        apply_settings_block(
            block,
            &mut effective_secrets,
            &mut effective_mcp_servers,
            &mut effective_factory_hooks,
            &mut effective_network_policy,
            &mut effective_cloud_providers,
            &mut effective_integrations,
            &mut effective_worker_defaults,
            &mut effective_scorer_defaults,
        );
    }

    // Apply `factory.yaml` own fields on top of inherited settings (explicit [] / {} clears!)
    if let Some(s) = &manifest.secrets {
        effective_secrets = s.clone();
    }
    if let Some(m) = &manifest.mcp_servers {
        effective_mcp_servers = m.clone();
    }
    if let Some(h) = &manifest.hooks {
        effective_factory_hooks = h.clone();
    }
    if manifest.network_policy.is_some() {
        effective_network_policy = manifest.network_policy.clone();
    }
    if manifest.cloud_providers.is_some() {
        effective_cloud_providers = manifest.cloud_providers.clone();
    }
    if let Some(ig) = &manifest.integrations {
        effective_integrations = ig.clone();
    }
    if let Some(wd) = &manifest.worker_defaults {
        effective_worker_defaults = wd.clone();
    }
    if let Some(sd) = &manifest.scorer_defaults {
        effective_scorer_defaults = sd.clone();
    }

    for (i, hook) in effective_factory_hooks.iter().enumerate() {
        if let Some(rref) = &hook.repository {
            validate_repo_ref_in_factory(&manifest, rref, &format!("factory.yaml.hooks[{i}]"))?;
        }
    }
    if let Some(wd_hooks) = &effective_worker_defaults.hooks {
        for (i, hook) in wd_hooks.iter().enumerate() {
            if let Some(rref) = &hook.repository {
                validate_repo_ref_in_factory(
                    &manifest,
                    rref,
                    &format!("factory.yaml.workerDefaults.hooks[{i}]"),
                )?;
            }
        }
    }

    // Pre-scan direct references to `<alias>/<name>` across Factory resources (SPEC §4.1)
    let mut direct_refs = scan_direct_references(
        bundle,
        &effective_worker_defaults,
        &effective_scorer_defaults,
        raw_blueprint.as_ref(),
    );
    collect_shared_references(bundle, &loaded_sources, &mut direct_refs);

    // 4. Discover skills (imported shared skills -> Factory-wide local skills)
    // A local skill replaces an imported one of the same name.
    let local_skills = discover_factory_skills(&bundle.files)?;
    let mut factory_skills = BTreeMap::new();
    for src in loaded_sources.values() {
        for skill in src.selected_skills()? {
            if !local_skills.contains_key(&skill.name) {
                insert_unique_skill(&mut factory_skills, skill)?;
            }
        }
    }
    factory_skills.extend(local_skills);

    let mut content = CompiledContentBudget::default();

    // 5. Discover & compile Routers (selected shared + direct-import overrides)
    let routers = compile_all_routers(bundle, &loaded_sources)?;

    // 6. Discover & compile Runners (local + direct-import overrides + selected shared)
    let runners = compile_all_runners(
        bundle,
        &imports,
        &loaded_sources,
        &direct_refs,
        &mut content,
    )?;

    if let FieldOverride::Value(rname) = &effective_worker_defaults.runner {
        let rkey = canonicalize_component_key(rname);
        if !runners.contains_key(&rkey) {
            return Err(DomainError::validation(format!(
                "factory.yaml.workerDefaults.runner: runner '{rname}' does not exist"
            )));
        }
    }
    if let FieldOverride::Value(rname) = &effective_scorer_defaults.runner {
        let rkey = canonicalize_component_key(rname);
        if !runners.contains_key(&rkey) {
            return Err(DomainError::validation(format!(
                "factory.yaml.scorerDefaults.runner: runner '{rname}' does not exist"
            )));
        }
    }

    // 7. Discover & compile Workers (local + direct-import overrides + selected shared)
    let CompiledWorkersOutput {
        workers,
        foreman_worker,
        worker_extends_origins,
    } = compile_all_workers(
        bundle,
        &manifest,
        &effective_worker_defaults,
        &effective_factory_hooks,
        &effective_network_policy,
        &factory_skills,
        &runners,
        &imports,
        &loaded_sources,
        &direct_refs,
        &mut content,
    )?;

    for worker in workers.values() {
        worker.cobordum_tools()?;
    }

    // 8. Compile & verify Blueprint (if declared)
    let blueprint = match raw_blueprint {
        None => None,
        Some(bp_ordered) => Some(compile_blueprint(
            &bp_ordered,
            bundle,
            &workers,
            &foreman_worker,
            &worker_extends_origins,
            &imports,
            &loaded_sources,
            &mut content,
        )?),
    };

    // 9. Discover & compile Automations
    let automations = compile_all_automations(
        bundle,
        &manifest,
        &workers,
        &foreman_worker,
        &runners,
        blueprint.as_ref(),
        &imports,
        &loaded_sources,
        &mut content,
    )?;

    // 10. Discover & compile Webhooks
    let mut webhooks = BTreeMap::new();
    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("webhooks/")
            && let Some(wname) = rest.strip_suffix(".yaml")
            && !wname.contains('/')
        {
            let wh = parse_webhook(wname, content)?;
            webhooks.insert(wname.to_owned(), wh);
        }
    }

    // 11. Discover & compile Scorers (strictly isolated from `workerDefaults`)
    let scorers = compile_all_scorers(
        bundle,
        &effective_scorer_defaults,
        &workers,
        &runners,
        blueprint.as_ref(),
        &imports,
        &loaded_sources,
        &mut content,
    )?;

    // 12. Discover & compile Benchmarks
    let benchmarks = compile_all_benchmarks(bundle, &workers, &runners, blueprint.as_ref())?;

    // Resolve the exact sidecars once so a later mutation of the raw bundle
    // cannot silently change the rules that were compiled and audited.
    let hook_files = workers
        .values()
        .flat_map(|worker| worker.worker_hooks.iter())
        .chain(&effective_factory_hooks)
        .filter_map(|hook| hook.policy_file(&bundle.files))
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .map(|(path, content)| (path.clone(), content.clone()))
        .collect();

    // 13. Assemble CompiledOpenFactory and compute deterministic SHA-256 `effective_hash`
    let mut compiled = CompiledOpenFactory {
        schema_version: manifest.schema_version.clone(),
        manifest,
        effective_secrets,
        effective_mcp_servers,
        effective_factory_hooks,
        hook_files,
        effective_network_policy,
        effective_cloud_providers,
        effective_integrations,
        effective_worker_defaults,
        effective_scorer_defaults,
        imports,
        workers,
        foreman_worker,
        skills: factory_skills,
        blueprint,
        automations,
        runners,
        routers,
        webhooks,
        scorers,
        benchmarks,
        effective_hash: String::new(),
    };

    compiled.refresh_effective_hash()?;
    if let Some(inputs) = inputs {
        inputs.collect(&compiled, direct_refs.prompt_files, loaded_sources);
    }

    Ok(compiled)
}

impl CompiledOpenFactory {
    /// Recompute the execution identity after applying a benchmark or automation override.
    pub fn refresh_effective_hash(&mut self) -> DomainResult<()> {
        self.effective_hash.clear();
        let canonical_bytes = serde_json::to_vec(&*self).map_err(|e| {
            DomainError::internal(format!(
                "failed to serialize compiled Open Factory for hashing: {e}"
            ))
        })?;
        self.effective_hash = hex::encode(Sha256::digest(&canonical_bytes));
        Ok(())
    }
}

// =============================================================================
// 14. Sub-Compilers
// =============================================================================

/// Collects inherited settings from the strongest block to the weakest. Each block replaces
/// whole fields, so only the strongest occurrence of a shared ancestor can matter. Skipping the
/// others reads every file once, where following every path of a layered diamond is exponential.
struct SettingsChain<'a> {
    imports: &'a BTreeMap<String, ImportManifest>,
    loaded_sources: &'a BTreeMap<String, LoadedImportSource>,
    local_files: &'a BTreeMap<String, String>,
    visiting: BTreeSet<String>,
    /// Longest chain below each finished block, so a skipped path still meets the depth limit.
    heights: BTreeMap<String, usize>,
    blocks: Vec<RawSettingsBlock>,
}

impl SettingsChain<'_> {
    fn visit(&mut self, alias: &str, name: &str) -> DomainResult<usize> {
        let too_deep = || {
            DomainError::validation(format!(
                "settings extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
            ))
        };
        let visit_key = format!("{alias}/{name}");
        if let Some(height) = self.heights.get(&visit_key) {
            if self.visiting.len() + height > MAX_EXTENDS_DEPTH {
                return Err(too_deep());
            }
            return Ok(*height);
        }
        if !self.imports.contains_key(alias) {
            return Err(DomainError::validation(format!(
                "settings '{alias}/{name}': import alias '{alias}' is not declared under imports/"
            )));
        }
        let src = self.loaded_sources.get(alias).ok_or_else(|| {
            DomainError::validation(format!(
                "settings '{alias}/{name}': imported source '{alias}' is not loaded in bundle.imported_sources"
            ))
        })?;
        if !self.visiting.insert(visit_key.clone()) {
            return Err(DomainError::validation(format!(
                "cyclic settings extends detected involving '{visit_key}'"
            )));
        }
        if self.visiting.len() > MAX_EXTENDS_DEPTH {
            return Err(too_deep());
        }

        src.check_selected(SharedKind::Settings, name, &format!("settings/{name}"))?;

        let path = format!("settings/{name}.yaml");
        let raw = src.input(&path).ok_or_else(|| {
            DomainError::validation(format!(
                "settings '{alias}/{name}': file '{path}' not found in imported source '{alias}'"
            ))
        })?;
        let mut block = parse_settings_block(raw, &format!("@{alias}/{path}"))?;
        for runner in [
            block.worker_defaults.as_mut().map(|d| &mut d.runner),
            block.scorer_defaults.as_mut().map(|d| &mut d.runner),
        ]
        .into_iter()
        .flatten()
        {
            src.qualify_runner(runner, self.local_files);
        }
        let parents = std::mem::take(&mut block.extends);
        self.blocks.push(block);

        let mut height = 1;
        for parent in parents.iter().rev() {
            match parent {
                SettingsParent::SameSource(pname) => {
                    height = height.max(1 + self.visit(alias, pname)?);
                }
                SettingsParent::CrossSource {
                    source,
                    path,
                    name: pname,
                } => {
                    return Err(DomainError::validation(format!(
                        "settings '{alias}/{name}': cross-source parent '{}/{}:{}{pname}' cannot be resolved without matching imported source alias",
                        source.owner,
                        source.repo,
                        path.as_deref().map(|p| format!("{p}/")).unwrap_or_default()
                    )));
                }
            }
        }
        self.visiting.remove(&visit_key);
        self.heights.insert(visit_key, height);
        Ok(height)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_settings_block(
    block: &RawSettingsBlock,
    secrets: &mut Vec<String>,
    mcp_servers: &mut BTreeMap<String, McpServerEntry>,
    hooks: &mut Vec<HookSource>,
    network_policy: &mut Option<NetworkPolicy>,
    cloud_providers: &mut Option<CloudProviders>,
    integrations: &mut Vec<FactoryIntegration>,
    worker_defaults: &mut WorkerDefaults,
    scorer_defaults: &mut ScorerDefaults,
) {
    let _ = &block.description;
    if let Some(s) = &block.secrets {
        *secrets = s.clone();
    }
    if let Some(m) = &block.mcp_servers {
        *mcp_servers = m.clone();
    }
    if let Some(h) = &block.hooks {
        *hooks = h.clone();
    }
    if let FieldOverride::Value(np) = &block.network_policy {
        *network_policy = Some(np.clone());
    }
    if let Some(cp) = &block.cloud_providers {
        *cloud_providers = Some(cp.clone());
    }
    if let Some(ig) = &block.integrations {
        *integrations = ig.clone();
    }
    if let Some(wd) = &block.worker_defaults {
        *worker_defaults = wd.clone();
    }
    if let Some(sd) = &block.scorer_defaults {
        *scorer_defaults = sd.clone();
    }
}

fn compile_all_routers(
    bundle: &OpenFactoryBundle,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
) -> DomainResult<BTreeMap<String, CompiledRouter>> {
    let mut direct_overrides: BTreeMap<String, BTreeMap<String, serde_json::Value>> =
        BTreeMap::new();
    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("routers/")
            && let Some(stem) = rest.strip_suffix(".yaml")
        {
            if let Some(without_at) = stem.strip_prefix('@') {
                if parse_shared_import_ref(without_at).is_none() {
                    return Err(DomainError::validation(format!(
                        "{path}: invalid direct-import router override path"
                    )));
                }
                let map = parse_yaml_mapping_strict(content)
                    .map_err(|e| DomainError::validation(format!("{path}: {}", e.message)))?;
                direct_overrides.insert(stem.to_owned(), map.into_iter().collect());
            } else if !stem.contains('/') {
                return Err(DomainError::validation(format!(
                    "{path}: local routers must use direct-import override path 'routers/@<alias>/<name>.yaml'"
                )));
            }
        }
    }

    let mut compiled = BTreeMap::new();
    let mut matched_overrides = BTreeSet::new();
    for src in loaded_sources.values() {
        for rname in src.selection(SharedKind::Routers).iter() {
            let key = format!("@{}/{rname}", src.alias);
            let spath = format!("routers/{rname}.yaml");
            let Some(raw_yaml) = src.input(&spath) else {
                continue;
            };
            let mut config: BTreeMap<String, serde_json::Value> =
                parse_yaml_mapping_strict(raw_yaml)
                    .map_err(|e| {
                        DomainError::validation(format!("@{}/{spath}: {}", src.alias, e.message))
                    })?
                    .into_iter()
                    .collect();
            if let Some(ov) = direct_overrides.get(&key) {
                matched_overrides.insert(key.clone());
                for (k, v) in ov {
                    config.insert(k.clone(), v.clone());
                }
            }
            compiled.insert(
                key.clone(),
                CompiledRouter {
                    name: key,
                    config,
                    materialized_from_import: true,
                },
            );
        }
    }

    for ov_key in direct_overrides.keys() {
        if !matched_overrides.contains(ov_key) {
            return Err(DomainError::validation(format!(
                "routers/{ov_key}.yaml: direct-import override does not match any selected imported router"
            )));
        }
    }

    Ok(compiled)
}

fn compile_all_runners(
    bundle: &OpenFactoryBundle,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    direct_refs: &DirectReferenceIndex,
    content: &mut CompiledContentBudget,
) -> DomainResult<BTreeMap<String, CompiledRunner>> {
    let mut local_raw: BTreeMap<String, RawRunner> = BTreeMap::new();
    let mut direct_overrides: BTreeMap<String, RawRunner> = BTreeMap::new();
    let mut extended_shared: BTreeSet<String> = BTreeSet::new();

    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("runners/")
            && let Some(stem) = rest.strip_suffix(".yaml")
        {
            if stem.starts_with('@') {
                let Some(without_at) = stem.strip_prefix('@') else {
                    continue;
                };
                if parse_shared_import_ref(without_at).is_none() {
                    return Err(DomainError::validation(format!(
                        "{path}: invalid direct-import override path"
                    )));
                }
                let raw = parse_raw_runner(content, path, true, None)?;
                direct_overrides.insert(stem.to_owned(), raw);
            } else if !stem.contains('/') {
                let raw = parse_raw_runner(content, path, false, None)?;
                local_raw.insert(stem.to_owned(), raw);
            }
        }
    }

    let mut compiled = BTreeMap::new();
    for (name, raw) in &local_raw {
        let mut visiting = BTreeSet::new();
        let mut transitive_ancestors = BTreeSet::new();
        let runner = resolve_runner(
            name,
            raw,
            false,
            imports,
            loaded_sources,
            &mut visiting,
            &mut transitive_ancestors,
        )?;
        extended_shared.extend(transitive_ancestors);
        content.charge(&runner, &format!("runners/{name}.yaml"))?;
        compiled.insert(name.clone(), runner);
    }

    let mut matched_overrides = BTreeSet::new();
    for src in loaded_sources.values() {
        for sname in src.selection(SharedKind::Runners).iter() {
            let key = format!("@{}/{sname}", src.alias);
            let path = format!("runners/{sname}.yaml");
            let Some(raw_yaml) = src.input(&path) else {
                continue;
            };
            if let Some(override_raw) = direct_overrides.get(&key) {
                matched_overrides.insert(key.clone());
                let base_raw = src.raw_runner(&path, raw_yaml)?;
                let mut visiting = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let base = resolve_runner(
                    &key,
                    &base_raw,
                    true,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored,
                )?;
                let merged = merge_runner_over_base(&key, &base, override_raw, true)?;
                content.charge(&merged, &format!("runners/{key}.yaml"))?;
                compiled.insert(key, merged);
            } else if !extended_shared.contains(&key) || direct_refs.runners.contains(&key) {
                let base_raw = src.raw_runner(&path, raw_yaml)?;
                let mut visiting = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let runner = resolve_runner(
                    &key,
                    &base_raw,
                    true,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored,
                )?;
                content.charge(&runner, &format!("runners/{key}.yaml"))?;
                compiled.insert(key, runner);
            }
        }
    }

    for ov_key in direct_overrides.keys() {
        if !matched_overrides.contains(ov_key) {
            return Err(DomainError::validation(format!(
                "runners/{ov_key}.yaml: direct-import override does not match any selected imported runner"
            )));
        }
    }

    Ok(compiled)
}

#[allow(clippy::too_many_arguments)]
fn resolve_runner(
    name: &str,
    raw: &RawRunner,
    from_import: bool,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    visiting: &mut BTreeSet<String>,
    ancestors: &mut BTreeSet<String>,
) -> DomainResult<CompiledRunner> {
    if !visiting.insert(name.to_owned()) {
        return Err(DomainError::validation(format!(
            "cyclic runner extends detected involving '{name}'"
        )));
    }
    if visiting.len() > MAX_EXTENDS_DEPTH {
        visiting.remove(name);
        return Err(DomainError::validation(format!(
            "runner extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
        )));
    }
    let result = match &raw.extends {
        None => {
            let os = raw.platform_os.unwrap_or(RunnerOs::Linux);
            validate_runner_platform_rules(
                os,
                raw.platform_linux.is_some(),
                raw.platform_mac.is_some(),
                &format!("runners/{name}.yaml"),
            )?;
            Ok(CompiledRunner {
                name: name.to_owned(),
                description: match &raw.description {
                    FieldOverride::Value(s) => Some(s.clone()),
                    FieldOverride::Omitted | FieldOverride::Null => None,
                },
                setup_commands: raw.setup_commands.clone().unwrap_or_default(),
                instance_shape: raw.instance_shape.clone(),
                capabilities: raw.capabilities.clone(),
                platform: RunnerPlatform {
                    os,
                    arch: raw.platform_arch,
                    linux: raw.platform_linux.clone(),
                    mac: raw.platform_mac.clone(),
                    extensions: raw.platform_extensions.clone(),
                },
                materialized_from_import: from_import,
                extensions: raw.extensions.clone(),
            })
        }
        Some(SharedRef::Import {
            alias,
            name: base_name,
        }) => {
            if !imports.contains_key(alias) {
                return Err(DomainError::validation(format!(
                    "runners/{name}.yaml: import alias '{alias}' is not declared"
                )));
            }
            let src = loaded_sources.get(alias).ok_or_else(|| {
                DomainError::validation(format!(
                    "runners/{name}.yaml: cannot resolve shared runner '{alias}/{base_name}' (imported source '{alias}' not loaded)"
                ))
            })?;
            src.check_selected(
                SharedKind::Runners,
                base_name,
                &format!("runners/{name}.yaml"),
            )?;
            let spath = format!("runners/{base_name}.yaml");
            let base_yaml = src.input(&spath).ok_or_else(|| {
                DomainError::validation(format!(
                    "runners/{name}.yaml: shared runner '{alias}/{base_name}' not found"
                ))
            })?;
            let base_key = format!("@{alias}/{base_name}");
            ancestors.insert(base_key.clone());
            let base_raw = src.raw_runner(&spath, base_yaml)?;
            let base = resolve_runner(
                &base_key,
                &base_raw,
                true,
                imports,
                loaded_sources,
                visiting,
                ancestors,
            )?;
            merge_runner_over_base(name, &base, raw, from_import)
        }
        Some(_) => Err(DomainError::validation(format!(
            "runners/{name}.yaml: unable to resolve external runner extends offline"
        ))),
    };
    visiting.remove(name);
    result
}

fn merge_runner_over_base(
    name: &str,
    base: &CompiledRunner,
    overlay: &RawRunner,
    from_import: bool,
) -> DomainResult<CompiledRunner> {
    let description = match &overlay.description {
        FieldOverride::Omitted => base.description.clone(),
        FieldOverride::Null => None,
        FieldOverride::Value(s) => Some(s.clone()),
    };
    let setup_commands = overlay
        .setup_commands
        .clone()
        .unwrap_or_else(|| base.setup_commands.clone());
    let instance_shape = overlay
        .instance_shape
        .clone()
        .or_else(|| base.instance_shape.clone());
    let capabilities = overlay
        .capabilities
        .clone()
        .or_else(|| base.capabilities.clone());

    let mut platform = base.platform.clone();
    if overlay.platform_present {
        if let Some(os) = overlay.platform_os {
            if os != platform.os {
                platform.linux = None;
                platform.mac = None;
            }
            platform.os = os;
        }
        if let Some(arch) = overlay.platform_arch {
            platform.arch = Some(arch);
        }
        if let Some(linux) = &overlay.platform_linux {
            platform.linux = Some(linux.clone());
        }
        if let Some(mac) = &overlay.platform_mac {
            platform.mac = Some(mac.clone());
        }
        for (k, v) in &overlay.platform_extensions {
            platform.extensions.insert(k.clone(), v.clone());
        }
    }

    validate_runner_platform_rules(
        platform.os,
        platform.linux.is_some(),
        platform.mac.is_some(),
        &format!("runners/{name}.yaml"),
    )?;

    let mut extensions = base.extensions.clone();
    for (k, v) in &overlay.extensions {
        extensions.insert(k.clone(), v.clone());
    }

    Ok(CompiledRunner {
        name: name.to_owned(),
        description,
        setup_commands,
        instance_shape,
        capabilities,
        platform,
        materialized_from_import: from_import,
        extensions,
    })
}

struct CompiledWorkersOutput {
    workers: BTreeMap<String, CompiledWorker>,
    foreman_worker: String,
    worker_extends_origins: BTreeMap<String, BTreeSet<String>>,
}

#[allow(clippy::too_many_arguments)]
fn compile_all_workers(
    bundle: &OpenFactoryBundle,
    manifest: &FactoryManifest,
    worker_defaults: &WorkerDefaults,
    factory_hooks: &[HookSource],
    factory_network_policy: &Option<NetworkPolicy>,
    factory_skills: &BTreeMap<String, CompiledSkill>,
    runners: &BTreeMap<String, CompiledRunner>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    direct_refs: &DirectReferenceIndex,
    content: &mut CompiledContentBudget,
) -> DomainResult<CompiledWorkersOutput> {
    let mut local_raw: BTreeMap<String, RawWorker> = BTreeMap::new();
    let mut direct_overrides: BTreeMap<String, RawWorker> = BTreeMap::new();
    let mut extended_shared: BTreeSet<String> = BTreeSet::new();
    let mut worker_extends_origins: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("workers/")
            && let Some(dir_part) = rest.strip_suffix("/worker.md")
        {
            if dir_part.starts_with('@') {
                let Some(without_at) = dir_part.strip_prefix('@') else {
                    continue;
                };
                if parse_shared_import_ref(without_at).is_none() {
                    return Err(DomainError::validation(format!(
                        "{path}: invalid direct-import worker override path"
                    )));
                }
                let raw = parse_raw_worker(content, path, true, None)?;
                direct_overrides.insert(dir_part.to_owned(), raw);
            } else if !dir_part.contains('/') {
                let raw = parse_raw_worker(content, path, false, None)?;
                local_raw.insert(dir_part.to_owned(), raw);
            }
        }
    }

    let mut compiled = BTreeMap::new();
    for (name, raw) in &local_raw {
        let mut visiting = BTreeSet::new();
        let mut ancestors = BTreeSet::new();
        let mut origins = BTreeSet::new();
        let worker = resolve_worker(
            name,
            raw,
            false,
            None,
            bundle,
            manifest,
            worker_defaults,
            factory_hooks,
            factory_network_policy,
            factory_skills,
            runners,
            imports,
            loaded_sources,
            &mut visiting,
            &mut ancestors,
            &mut origins,
        )?;
        extended_shared.extend(ancestors);
        if !origins.is_empty() {
            worker_extends_origins.insert(name.clone(), origins);
        }
        content.charge(&worker, &format!("workers/{name}/worker.md"))?;
        compiled.insert(name.clone(), worker);
    }

    let mut matched_overrides = BTreeSet::new();
    for src in loaded_sources.values() {
        for sname in src.selection(SharedKind::Workers).iter() {
            let key = format!("@{}/{sname}", src.alias);
            let spath = format!("workers/{sname}/worker.md");
            let Some(raw_md) = src.input(&spath) else {
                continue;
            };
            if let Some(override_raw) = direct_overrides.get(&key) {
                matched_overrides.insert(key.clone());
                let base_raw = src.raw_worker(&spath, raw_md, &bundle.files)?;
                let mut visiting = BTreeSet::new();
                let mut ignored_anc = BTreeSet::new();
                let mut ignored_orig = BTreeSet::new();
                let base_worker = resolve_worker(
                    &key,
                    &base_raw,
                    true,
                    Some((&src.alias, sname)),
                    bundle,
                    manifest,
                    worker_defaults,
                    factory_hooks,
                    factory_network_policy,
                    factory_skills,
                    runners,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored_anc,
                    &mut ignored_orig,
                )?;
                // Direct-import worker override acts as extending the imported worker:
                // preserves inherited workerRole & base prompt when omitted/empty!
                let merged = overlay_worker_on_compiled(
                    &key,
                    &base_worker,
                    override_raw,
                    true,
                    true,
                    None,
                    bundle,
                    manifest,
                    factory_hooks,
                    factory_skills,
                    runners,
                )?;
                content.charge(&merged, &format!("workers/{key}/worker.md"))?;
                compiled.insert(key, merged);
            } else if !extended_shared.contains(&key) || direct_refs.workers.contains(&key) {
                let base_raw = src.raw_worker(&spath, raw_md, &bundle.files)?;
                let mut visiting = BTreeSet::new();
                let mut ignored_anc = BTreeSet::new();
                let mut ignored_orig = BTreeSet::new();
                let worker = resolve_worker(
                    &key,
                    &base_raw,
                    true,
                    Some((&src.alias, sname)),
                    bundle,
                    manifest,
                    worker_defaults,
                    factory_hooks,
                    factory_network_policy,
                    factory_skills,
                    runners,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored_anc,
                    &mut ignored_orig,
                )?;
                content.charge(&worker, &format!("workers/{key}/worker.md"))?;
                compiled.insert(key, worker);
            }
        }
    }

    for ov_key in direct_overrides.keys() {
        if !matched_overrides.contains(ov_key) {
            return Err(DomainError::validation(format!(
                "workers/{ov_key}/worker.md: direct-import override does not match any selected imported worker"
            )));
        }
    }

    // Invariant: >= 1 effective worker, every effective worker resolves model or harness,
    // AND exact 1 effective foreman!
    if compiled.is_empty() {
        return Err(DomainError::validation(
            "Factory must define at least one effective worker",
        ));
    }
    for (wname, worker) in &compiled {
        if worker.execution.is_none() {
            return Err(DomainError::validation(format!(
                "workers/{wname}/worker.md: effective worker must resolve to either 'model' or 'harness' (none provided in worker or workerDefaults)"
            )));
        }
    }

    let foremen: Vec<String> = compiled
        .iter()
        .filter(|(_, w)| w.worker_role == WorkerRole::Foreman)
        .map(|(k, _)| k.clone())
        .collect();
    if foremen.len() != 1 {
        return Err(DomainError::validation(format!(
            "Factory must have exactly one effective worker with workerRole 'foreman', found {} ({:?})",
            foremen.len(),
            foremen
        )));
    }
    let foreman_worker = foremen[0].clone();

    for (wname, worker) in &compiled {
        if let Some(spawnable) = &worker.spawnable_by {
            if manifest.has_blueprint {
                return Err(DomainError::validation(format!(
                    "workers/{wname}/worker.md: 'spawnableBy' is forbidden when factory.yaml declares a blueprint"
                )));
            }
            for caller in spawnable {
                let ckey = canonicalize_component_key(caller);
                if !compiled.contains_key(&ckey) {
                    return Err(DomainError::validation(format!(
                        "workers/{wname}/worker.md: spawnableBy references unknown worker '{caller}'"
                    )));
                }
            }
        }
    }

    Ok(CompiledWorkersOutput {
        workers: compiled,
        foreman_worker,
        worker_extends_origins,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_worker(
    name: &str,
    raw: &RawWorker,
    from_import: bool,
    shared_origin: Option<(&str, &str)>,
    bundle: &OpenFactoryBundle,
    manifest: &FactoryManifest,
    worker_defaults: &WorkerDefaults,
    factory_hooks: &[HookSource],
    factory_network_policy: &Option<NetworkPolicy>,
    factory_skills: &BTreeMap<String, CompiledSkill>,
    runners: &BTreeMap<String, CompiledRunner>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    visiting: &mut BTreeSet<String>,
    ancestors: &mut BTreeSet<String>,
    origins: &mut BTreeSet<String>,
) -> DomainResult<CompiledWorker> {
    // Warp-hosted bases have no same-source alias. Use the actual origin,
    // which also covers indirect bases and imported workers with overrides.
    if from_import
        && raw
            .extensions
            .get("x-cobordum")
            .and_then(|ext| ext.get("tools"))
            .is_some()
    {
        return Err(DomainError::validation(format!(
            "{name}: imported workers cannot supply x-cobordum.tools"
        )));
    }
    if !visiting.insert(name.to_owned()) {
        return Err(DomainError::validation(format!(
            "cyclic worker extends detected involving '{name}'"
        )));
    }
    if visiting.len() > MAX_EXTENDS_DEPTH {
        visiting.remove(name);
        return Err(DomainError::validation(format!(
            "worker extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
        )));
    }

    let base_from_defaults = {
        let base_exec = if let Some(m) = &worker_defaults.model {
            Some(ExecutionSelection::Model { model: m.clone() })
        } else {
            worker_defaults
                .harness
                .clone()
                .map(ExecutionSelection::Harness)
        };
        let base_runner = match &worker_defaults.runner {
            FieldOverride::Value(r) => Some(r.clone()),
            FieldOverride::Omitted | FieldOverride::Null => None,
        };
        CompiledWorker {
            name: name.to_owned(),
            description: None,
            worker_role: WorkerRole::Custom,
            spawnable_by: None,
            execution: base_exec,
            runner: base_runner,
            secrets: worker_defaults.secrets.clone().unwrap_or_default(),
            mcp_servers: worker_defaults.mcp_servers.clone().unwrap_or_default(),
            required_repos: Vec::new(),
            worker_hooks: worker_defaults.hooks.clone().unwrap_or_default(),
            effective_hooks: Vec::new(),
            network_policy: factory_network_policy.clone(),
            prompt: String::new(),
            params: BTreeMap::new(),
            // The overlay adds factory skills. A copy here would be held at every level of `extends`.
            effective_skills: BTreeMap::new(),
            materialized_from_import: from_import,
            extensions: BTreeMap::new(),
        }
    };

    let shared_worker_skills = if let Some((alias, sname)) = shared_origin
        && let Some(src) = loaded_sources.get(alias)
    {
        Some(discover_worker_skills(
            &src.files,
            sname,
            Some(&format!("@{alias}")),
        )?)
    } else {
        None
    };

    let result = match &raw.extends {
        None => overlay_worker_on_compiled(
            name,
            &base_from_defaults,
            raw,
            false,
            from_import,
            shared_worker_skills.as_ref(),
            bundle,
            manifest,
            factory_hooks,
            factory_skills,
            runners,
        ),
        Some(SharedRef::Import {
            alias,
            name: base_name,
        }) => {
            if !imports.contains_key(alias) {
                return Err(DomainError::validation(format!(
                    "workers/{name}/worker.md: import alias '{alias}' is not declared"
                )));
            }
            let src = loaded_sources.get(alias).ok_or_else(|| {
                DomainError::validation(format!(
                    "workers/{name}/worker.md: cannot resolve shared worker '{alias}/{base_name}' (imported source '{alias}' not loaded)"
                ))
            })?;
            src.check_selected(
                SharedKind::Workers,
                base_name,
                &format!("workers/{name}/worker.md"),
            )?;
            let spath = format!("workers/{base_name}/worker.md");
            let base_md = src.input(&spath).ok_or_else(|| {
                DomainError::validation(format!(
                    "workers/{name}/worker.md: shared worker '{alias}/{base_name}' not found"
                ))
            })?;
            let base_key = format!("@{alias}/{base_name}");
            ancestors.insert(base_key.clone());
            origins.insert(base_name.clone());
            origins.insert(format!("{alias}/{base_name}"));
            origins.insert(base_key.clone());

            let base_raw = src.raw_worker(&spath, base_md, &bundle.files)?;
            let base_compiled = resolve_worker(
                &base_key,
                &base_raw,
                true,
                Some((alias, base_name)),
                bundle,
                manifest,
                worker_defaults,
                factory_hooks,
                factory_network_policy,
                factory_skills,
                runners,
                imports,
                loaded_sources,
                visiting,
                ancestors,
                origins,
            )?;
            overlay_worker_on_compiled(
                name,
                &base_compiled,
                raw,
                true,
                from_import,
                shared_worker_skills.as_ref(),
                bundle,
                manifest,
                factory_hooks,
                factory_skills,
                runners,
            )
        }
        Some(SharedRef::Warp { reference }) => {
            let Some(warp_src) = bundle.imported_sources.get("warp") else {
                return Err(DomainError::validation(format!(
                    "workers/{name}/worker.md: cannot resolve Warp-hosted shared worker '{reference}' offline without imported source"
                )));
            };
            let lookup_key = reference.split('@').next().unwrap_or(reference);
            origins.insert(lookup_key.to_owned());
            let spath = format!("{lookup_key}/worker.md");
            let base_md = warp_src.files.get(&spath).ok_or_else(|| {
                DomainError::validation(format!(
                    "workers/{name}/worker.md: Warp-hosted shared worker '{reference}' not found in warp source"
                ))
            })?;
            let base_raw = parse_raw_worker(base_md, &spath, false, None)?;
            let mut base_compiled = resolve_worker(
                lookup_key,
                &base_raw,
                true,
                None,
                bundle,
                manifest,
                worker_defaults,
                factory_hooks,
                factory_network_policy,
                factory_skills,
                runners,
                imports,
                loaded_sources,
                visiting,
                ancestors,
                origins,
            )?;
            // SPEC §5.2: Extending a Warp hosted worker does NOT inherit hooks from the shared base
            base_compiled.worker_hooks = worker_defaults.hooks.clone().unwrap_or_default();
            overlay_worker_on_compiled(
                name,
                &base_compiled,
                raw,
                true,
                from_import,
                shared_worker_skills.as_ref(),
                bundle,
                manifest,
                factory_hooks,
                factory_skills,
                runners,
            )
        }
        Some(SharedRef::CrossSource {
            name: base_name, ..
        }) => Err(DomainError::validation(format!(
            "workers/{name}/worker.md: cannot resolve cross-source shared worker '{base_name}' offline"
        ))),
    };

    visiting.remove(name);
    result
}

#[allow(clippy::too_many_arguments)]
fn overlay_worker_on_compiled(
    name: &str,
    base: &CompiledWorker,
    raw: &RawWorker,
    is_extending: bool,
    from_import: bool,
    shared_worker_skills: Option<&BTreeMap<String, CompiledSkill>>,
    bundle: &OpenFactoryBundle,
    manifest: &FactoryManifest,
    factory_hooks: &[HookSource],
    factory_skills: &BTreeMap<String, CompiledSkill>,
    runners: &BTreeMap<String, CompiledRunner>,
) -> DomainResult<CompiledWorker> {
    let ctx = format!("workers/{name}/worker.md");

    let description = match &raw.description {
        FieldOverride::Omitted => base.description.clone(),
        FieldOverride::Null => None,
        FieldOverride::Value(s) => Some(s.clone()),
    };

    let worker_role = match raw.worker_role {
        FieldOverride::Omitted => {
            if is_extending {
                base.worker_role
            } else {
                WorkerRole::Custom
            }
        }
        FieldOverride::Null => WorkerRole::Custom,
        FieldOverride::Value(role) => role,
    };

    let spawnable_by = raw
        .spawnable_by
        .clone()
        .or_else(|| base.spawnable_by.clone());

    let execution = merge_execution_selection(
        base.execution.clone(),
        &raw.model,
        raw.harness.as_ref(),
        &ctx,
    )?;

    let runner = match &raw.runner {
        FieldOverride::Omitted | FieldOverride::Null => base.runner.clone(),
        FieldOverride::Value(r) => Some(r.clone()),
    };
    if let Some(rname) = &runner {
        let rkey = canonicalize_component_key(rname);
        if !runners.contains_key(&rkey) {
            return Err(DomainError::validation(format!(
                "{ctx}.runner: runner '{rname}' does not exist"
            )));
        }
    }

    let secrets = raw.secrets.clone().unwrap_or_else(|| base.secrets.clone());
    let mcp_servers = raw
        .mcp_servers
        .clone()
        .unwrap_or_else(|| base.mcp_servers.clone());

    let required_repos = raw
        .required_repos
        .clone()
        .unwrap_or_else(|| base.required_repos.clone());
    for (i, rref) in required_repos.iter().enumerate() {
        validate_repo_ref_in_factory(manifest, rref, &format!("{ctx}.requiredRepos[{i}]"))?;
    }

    let worker_hooks = raw
        .hooks
        .clone()
        .unwrap_or_else(|| base.worker_hooks.clone());
    for (i, hook) in worker_hooks.iter().enumerate() {
        if let Some(rref) = &hook.repository {
            validate_repo_ref_in_factory(manifest, rref, &format!("{ctx}.hooks[{i}]"))?;
        }
    }
    let mut effective_hooks = worker_hooks.clone();
    effective_hooks.extend_from_slice(factory_hooks);

    let network_policy = match &raw.network_policy {
        FieldOverride::Omitted | FieldOverride::Null => base.network_policy.clone(),
        FieldOverride::Value(np) => Some(np.clone()),
    };

    let mut params = base.params.clone();
    for (k, v) in &raw.params {
        params.insert(k.clone(), v.clone());
    }
    let prompt = if is_extending {
        if is_non_empty_string(&raw.body) {
            params.insert(
                "additional_instructions".to_owned(),
                PromptParamValue::Text {
                    text: raw.body.clone(),
                },
            );
        }
        base.prompt.clone()
    } else {
        raw.body.clone()
    };

    // Skills precedence: base/shared worker skills -> Factory-wide skills -> local worker skills!
    let mut effective_skills = factory_skills.clone();
    for (k, v) in &base.effective_skills {
        if v.worker_scoped {
            effective_skills.insert(k.clone(), v.clone());
        }
    }
    if let Some(sw_skills) = shared_worker_skills {
        for (k, v) in sw_skills {
            effective_skills.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in discover_worker_skills(&bundle.files, name, None)? {
        effective_skills.insert(k, v);
    }

    let mut extensions = base.extensions.clone();
    for (k, v) in &raw.extensions {
        extensions.insert(k.clone(), v.clone());
    }

    Ok(CompiledWorker {
        name: name.to_owned(),
        description,
        worker_role,
        spawnable_by,
        execution,
        runner,
        secrets,
        mcp_servers,
        required_repos,
        worker_hooks,
        effective_hooks,
        network_policy,
        prompt,
        params,
        effective_skills,
        materialized_from_import: from_import,
        extensions,
    })
}

/// State shared by every scope of one blueprint while its imports are expanded.
struct BlueprintExpansion<'a> {
    content: &'a mut CompiledContentBudget,
    visiting: BTreeSet<String>,
    /// Stage names are unique across the whole tree. Checking each one before its scope is
    /// expanded also means that a shared blueprint is expanded at most once.
    stage_names: BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn compile_blueprint(
    bp_ordered: &OrderedYaml,
    bundle: &OpenFactoryBundle,
    workers: &BTreeMap<String, CompiledWorker>,
    foreman_worker: &str,
    worker_extends_origins: &BTreeMap<String, BTreeSet<String>>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    content: &mut CompiledContentBudget,
) -> DomainResult<CompiledBlueprint> {
    let mut expansion = BlueprintExpansion {
        content,
        visiting: BTreeSet::new(),
        stage_names: BTreeSet::new(),
    };
    let root = expand_blueprint_root(
        bp_ordered,
        0,
        &bundle.files,
        None,
        bundle,
        workers,
        worker_extends_origins,
        imports,
        loaded_sources,
        &mut expansion,
        "factory.yaml.blueprint",
    )?;

    let mut max_scope_depth = 0usize;
    let mut containment_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let root_worker_key = canonicalize_component_key(&root.worker);
    if !workers.contains_key(&root_worker_key) {
        return Err(DomainError::validation(format!(
            "factory.yaml.blueprint.worker: worker '{}' does not exist",
            root.worker
        )));
    }
    if root_worker_key != foreman_worker {
        return Err(DomainError::validation(format!(
            "factory.yaml.blueprint.worker: root scope worker '{}' must be the Factory's foreman ('{foreman_worker}')",
            root.worker
        )));
    }

    validate_blueprint_scope(
        &root,
        workers,
        foreman_worker,
        &mut max_scope_depth,
        &mut containment_edges,
        "factory.yaml.blueprint",
    )?;

    validate_worker_containment_acyclic(&containment_edges)?;

    let blueprint = CompiledBlueprint {
        root,
        all_stage_names: expansion.stage_names,
        max_scope_depth,
    };
    blueprint.validate_gate_predicates()?;
    Ok(blueprint)
}

fn qualify_same_source_blueprint_worker(
    raw_worker: &str,
    same_source_alias: Option<&str>,
    local_files: &BTreeMap<String, String>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
) -> String {
    let mut worker = raw_worker.to_owned();
    if let Some(src) = same_source_alias.and_then(|alias| loaded_sources.get(alias)) {
        src.qualify_worker(&mut worker, local_files);
    }
    worker
}

#[allow(clippy::too_many_arguments)]
fn expand_blueprint_root(
    bp_ordered: &OrderedYaml,
    depth: usize,
    owning_files: &BTreeMap<String, String>,
    same_source_alias: Option<&str>,
    root_bundle: &OpenFactoryBundle,
    workers: &BTreeMap<String, CompiledWorker>,
    worker_extends_origins: &BTreeMap<String, BTreeSet<String>>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    expansion: &mut BlueprintExpansion<'_>,
    ctx: &str,
) -> DomainResult<CompiledScope> {
    if depth > MAX_BLUEPRINT_SCOPE_DEPTH {
        return Err(DomainError::validation(format!(
            "{ctx}: blueprint nested scope depth {depth} exceeds maximum {MAX_BLUEPRINT_SCOPE_DEPTH}"
        )));
    }
    let obj = bp_ordered.to_json_map().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: expected object, got {}",
            bp_ordered.type_name()
        ))
    })?;
    let extensions = split_known_and_extensions(
        &obj,
        &[
            "extends",
            "params",
            "staffing",
            "workers",
            "gateOverrides",
            "worker",
            "start",
            "stages",
        ],
        true,
        ctx,
    )?;

    if let Some(ext_val) = obj.get("extends") {
        for forbidden in ["worker", "start", "stages"] {
            if obj.contains_key(forbidden) {
                return Err(DomainError::validation(format!(
                    "{ctx}: blueprint with 'extends' must not declare '{forbidden}'"
                )));
            }
        }
        let sref = parse_shared_ref(
            ext_val,
            false,
            true,
            false,
            same_source_alias,
            &format!("{ctx}.extends"),
        )?;
        let imported_alias = match &sref {
            SharedRef::Import { alias, .. } => Some(alias.as_str()),
            _ => None,
        };
        let customs = parse_blueprint_customizations(bp_ordered, ctx)?;
        let mut expanded = resolve_shared_blueprint_scope(
            &sref,
            depth,
            root_bundle,
            workers,
            worker_extends_origins,
            imports,
            loaded_sources,
            expansion,
            ctx,
        )?;
        apply_blueprint_customizations(
            &mut expanded,
            &customs,
            worker_extends_origins,
            imported_alias,
            ctx,
        )?;
        for (k, v) in extensions {
            expanded.extensions.insert(k, v);
        }
        Ok(expanded)
    } else {
        for forbidden in ["params", "staffing", "workers", "gateOverrides"] {
            if obj.contains_key(forbidden) {
                return Err(DomainError::validation(format!(
                    "{ctx}: inline blueprint must not declare '{forbidden}' without 'extends'"
                )));
            }
        }
        let raw_worker = require_non_empty_str(&obj, "worker", ctx)?;
        let worker = qualify_same_source_blueprint_worker(
            raw_worker,
            same_source_alias,
            &root_bundle.files,
            loaded_sources,
        );
        let start_ordered = bp_ordered.map_get("start").ok_or_else(|| {
            DomainError::validation(format!("{ctx}: inline blueprint requires 'start'"))
        })?;
        let stages_ordered = bp_ordered.map_get("stages").ok_or_else(|| {
            DomainError::validation(format!("{ctx}: inline blueprint requires 'stages'"))
        })?;
        expand_inline_scope(
            worker,
            start_ordered,
            stages_ordered,
            depth,
            owning_files,
            same_source_alias,
            root_bundle,
            workers,
            worker_extends_origins,
            imports,
            loaded_sources,
            expansion,
            extensions,
            ctx,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_inline_scope(
    worker: String,
    start_ordered: &OrderedYaml,
    stages_ordered: &OrderedYaml,
    depth: usize,
    owning_files: &BTreeMap<String, String>,
    same_source_alias: Option<&str>,
    root_bundle: &OpenFactoryBundle,
    workers: &BTreeMap<String, CompiledWorker>,
    worker_extends_origins: &BTreeMap<String, BTreeSet<String>>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    expansion: &mut BlueprintExpansion<'_>,
    extensions: BTreeMap<String, serde_json::Value>,
    ctx: &str,
) -> DomainResult<CompiledScope> {
    if depth > MAX_BLUEPRINT_SCOPE_DEPTH {
        return Err(DomainError::validation(format!(
            "{ctx}: blueprint nested scope depth {depth} exceeds maximum {MAX_BLUEPRINT_SCOPE_DEPTH}"
        )));
    }
    let start_obj = start_ordered.to_json_map().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}.start: expected object, got {}",
            start_ordered.type_name()
        ))
    })?;
    let _start_ext =
        split_known_and_extensions(&start_obj, &["to"], true, &format!("{ctx}.start"))?;
    let start_to_val = start_obj.get("to").ok_or_else(|| {
        DomainError::validation(format!("{ctx}.start: missing required field 'to'"))
    })?;
    let start_to = parse_blueprint_edges(start_to_val, &format!("{ctx}.start.to"))?;

    let stages_entries = stages_ordered.as_map().ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}.stages: expected object, got {}",
            stages_ordered.type_name()
        ))
    })?;
    if stages_entries.is_empty() {
        return Err(DomainError::validation(format!(
            "{ctx}.stages: must declare at least 1 stage"
        )));
    }

    let mut stages = BTreeMap::new();
    for (stage_name, stage_ordered) in stages_entries {
        if !is_valid_blueprint_stage_name(stage_name) {
            return Err(DomainError::validation(format!(
                "{ctx}.stages: invalid stage name '{stage_name}' (must be non-empty, no '/' or ':', and not 'start', 'end', or 'foreman')"
            )));
        }
        let sctx = format!("{ctx}.stages.{stage_name}");
        if !expansion.stage_names.insert(stage_name.clone()) {
            return Err(DomainError::validation(format!(
                "{sctx}: duplicate stage name '{stage_name}' across blueprint"
            )));
        }
        let sobj = stage_ordered.to_json_map().ok_or_else(|| {
            DomainError::validation(format!(
                "{sctx}: expected object, got {}",
                stage_ordered.type_name()
            ))
        })?;
        let sext = split_known_and_extensions(
            &sobj,
            &[
                "displayName",
                "description",
                "worker",
                "extends",
                "params",
                "staffing",
                "workers",
                "gateOverrides",
                "inputs",
                "outputs",
                "prompt",
                "gates",
                "to",
                "start",
                "stages",
            ],
            true,
            &sctx,
        )?;

        let display_name = match optional_nullable_non_empty_str(&sobj, "displayName", &sctx)? {
            FieldOverride::Value(v) => Some(v),
            FieldOverride::Omitted | FieldOverride::Null => None,
        };
        let description = optional_text(&sobj, "description", &sctx)?;
        let inputs = match sobj.get("inputs") {
            None => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(other) => {
                return Err(DomainError::validation(format!(
                    "{sctx}.inputs: expected string, got {}",
                    json_type_name(other)
                )));
            }
        };
        let outputs = match sobj.get("outputs") {
            None => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(other) => {
                return Err(DomainError::validation(format!(
                    "{sctx}.outputs: expected string, got {}",
                    json_type_name(other)
                )));
            }
        };
        // Exact YAML declaration order preserved via `OrderedYaml`!
        let gates = match stage_ordered.map_get("gates") {
            None => Vec::new(),
            Some(gv) => parse_blueprint_gates_ordered(gv, &format!("{sctx}.gates"))?,
        };
        let to_val = sobj.get("to").ok_or_else(|| {
            DomainError::validation(format!("{sctx}: missing required field 'to'"))
        })?;
        let to = parse_blueprint_edges(to_val, &format!("{sctx}.to"))?;

        let (stage_worker, body) = if let Some(ext_val) = sobj.get("extends") {
            for forbidden in ["worker", "prompt", "start", "stages"] {
                if sobj.contains_key(forbidden) {
                    return Err(DomainError::validation(format!(
                        "{sctx}: imported scope stage with 'extends' must not declare '{forbidden}'"
                    )));
                }
            }
            let sref = parse_shared_ref(
                ext_val,
                false,
                true,
                false,
                same_source_alias,
                &format!("{sctx}.extends"),
            )?;
            let imported_alias = match &sref {
                SharedRef::Import { alias, .. } => Some(alias.as_str()),
                _ => None,
            };
            let customs = parse_blueprint_customizations(stage_ordered, &sctx)?;
            let mut sub_scope = resolve_shared_blueprint_scope(
                &sref,
                depth + 1,
                root_bundle,
                workers,
                worker_extends_origins,
                imports,
                loaded_sources,
                expansion,
                &sctx,
            )?;
            apply_blueprint_customizations(
                &mut sub_scope,
                &customs,
                worker_extends_origins,
                imported_alias,
                &sctx,
            )?;
            let w = sub_scope.worker.clone();
            (w, CompiledStageBody::Scope(Box::new(sub_scope)))
        } else {
            for forbidden in ["params", "staffing", "workers", "gateOverrides"] {
                if sobj.contains_key(forbidden) {
                    return Err(DomainError::validation(format!(
                        "{sctx}: non-extending stage must not declare '{forbidden}'"
                    )));
                }
            }
            let raw_sw = require_non_empty_str(&sobj, "worker", &sctx)?;
            let sw = qualify_same_source_blueprint_worker(
                raw_sw,
                same_source_alias,
                &root_bundle.files,
                loaded_sources,
            );
            let has_prompt = sobj.contains_key("prompt");
            let has_start = sobj.contains_key("start");
            let has_stages = sobj.contains_key("stages");

            if has_prompt && (has_start || has_stages) {
                return Err(DomainError::validation(format!(
                    "{sctx}: leaf stage 'prompt' is mutually exclusive with nested scope 'start'/'stages'"
                )));
            }
            if has_prompt {
                let pval = sobj
                    .get("prompt")
                    .ok_or_else(|| DomainError::validation(format!("{sctx}: missing 'prompt'")))?;
                let (prompt_text, prompt_file) =
                    resolve_stage_prompt(pval, owning_files, &format!("{sctx}.prompt"))?;
                if let Some(path) = prompt_file.as_deref()
                    && let Some(src) = same_source_alias.and_then(|alias| loaded_sources.get(alias))
                {
                    src.record_input(path);
                }
                expansion.content.charge(&prompt_text, &sctx)?;
                (
                    sw,
                    CompiledStageBody::Leaf {
                        prompt: prompt_text,
                        prompt_file,
                        params: BTreeMap::new(),
                    },
                )
            } else if has_start && has_stages {
                let sub_start = stage_ordered
                    .map_get("start")
                    .ok_or_else(|| DomainError::validation(format!("{sctx}: missing 'start'")))?;
                let sub_stages = stage_ordered
                    .map_get("stages")
                    .ok_or_else(|| DomainError::validation(format!("{sctx}: missing 'stages'")))?;
                let sub_scope = expand_inline_scope(
                    sw.clone(),
                    sub_start,
                    sub_stages,
                    depth + 1,
                    owning_files,
                    same_source_alias,
                    root_bundle,
                    workers,
                    worker_extends_origins,
                    imports,
                    loaded_sources,
                    expansion,
                    BTreeMap::new(),
                    &sctx,
                )?;
                (sw, CompiledStageBody::Scope(Box::new(sub_scope)))
            } else {
                return Err(DomainError::validation(format!(
                    "{sctx}: stage must declare either 'prompt' (leaf) or both 'start' and 'stages' (nested scope)"
                )));
            }
        };

        stages.insert(
            stage_name.clone(),
            CompiledStage {
                name: stage_name.clone(),
                display_name,
                description,
                worker: stage_worker,
                inputs,
                outputs,
                gates,
                to,
                body,
                extensions: sext,
            },
        );
    }

    Ok(CompiledScope {
        worker,
        depth,
        start_to,
        stages,
        extensions,
    })
}

fn resolve_stage_prompt(
    val: &serde_json::Value,
    owning_files: &BTreeMap<String, String>,
    ctx: &str,
) -> DomainResult<(String, Option<String>)> {
    match val {
        serde_json::Value::String(s) => {
            if !is_non_empty_string(s) {
                return Err(DomainError::validation(format!(
                    "{ctx}: inline prompt must be non-empty"
                )));
            }
            Ok((s.clone(), None))
        }
        serde_json::Value::Object(obj) => {
            let _ext = split_known_and_extensions(obj, &["file"], true, ctx)?;
            let rel_path = require_non_empty_str(obj, "file", ctx)?;
            validate_relative_posix_path(rel_path).map_err(|_| {
                DomainError::validation(format!(
                    "{ctx}.file: invalid relative path '{rel_path}' (must stay inside Factory root without '..')"
                ))
            })?;
            let content = owning_files.get(rel_path).ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.file: prompt file '{rel_path}' does not exist in Factory bundle"
                ))
            })?;
            Ok((content.clone(), Some(rel_path.to_owned())))
        }
        other => Err(DomainError::validation(format!(
            "{ctx}: expected inline string or {{ file }} object, got {}",
            json_type_name(other)
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_shared_blueprint_scope(
    sref: &SharedRef,
    depth: usize,
    root_bundle: &OpenFactoryBundle,
    workers: &BTreeMap<String, CompiledWorker>,
    worker_extends_origins: &BTreeMap<String, BTreeSet<String>>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    expansion: &mut BlueprintExpansion<'_>,
    ctx: &str,
) -> DomainResult<CompiledScope> {
    match sref {
        SharedRef::Import { alias, name } => {
            if !imports.contains_key(alias) {
                return Err(DomainError::validation(format!(
                    "{ctx}: blueprint import alias '{alias}' is not declared under imports/"
                )));
            }
            let src = loaded_sources.get(alias).ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}: cannot resolve shared blueprint '{alias}/{name}' (imported source '{alias}' not loaded)"
                ))
            })?;
            let visit_key = format!("{alias}/{name}");
            if !expansion.visiting.insert(visit_key.clone()) {
                return Err(DomainError::validation(format!(
                    "{ctx}: cyclic blueprint extends detected involving '{visit_key}'"
                )));
            }
            if expansion.visiting.len() > MAX_EXTENDS_DEPTH {
                expansion.visiting.remove(&visit_key);
                return Err(DomainError::validation(format!(
                    "{ctx}: blueprint extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
                )));
            }
            if let Err(e) = src.check_selected(SharedKind::Blueprints, name, ctx) {
                expansion.visiting.remove(&visit_key);
                return Err(e);
            }
            let bp_raw = src
                .input(&format!("blueprints/{name}.yaml"))
                .or_else(|| src.input(&format!("blueprints/{name}.yml")))
                .or_else(|| src.input(&format!("blueprints/{name}/blueprint.yaml")))
                .ok_or_else(|| {
                    DomainError::validation(format!(
                        "{ctx}: shared blueprint '{alias}/{name}' not found in imported source '{alias}'"
                    ))
                })?;
            let bp_ordered = parse_yaml_mapping_ordered(bp_raw)?;
            let res = expand_blueprint_root(
                &bp_ordered,
                depth,
                &src.files,
                Some(alias),
                root_bundle,
                workers,
                worker_extends_origins,
                imports,
                loaded_sources,
                expansion,
                &format!("@{alias}/blueprints/{name}"),
            );
            expansion.visiting.remove(&visit_key);
            res
        }
        SharedRef::Warp { reference } => {
            let Some(warp_src) = root_bundle.imported_sources.get("warp") else {
                return Err(DomainError::validation(format!(
                    "{ctx}: cannot resolve Warp-hosted shared blueprint '{reference}' offline without imported source"
                )));
            };
            let lookup_key = reference.split('@').next().unwrap_or(reference);
            if !expansion.visiting.insert(lookup_key.to_owned()) {
                return Err(DomainError::validation(format!(
                    "{ctx}: cyclic blueprint extends detected involving '{lookup_key}'"
                )));
            }
            if expansion.visiting.len() > MAX_EXTENDS_DEPTH {
                expansion.visiting.remove(lookup_key);
                return Err(DomainError::validation(format!(
                    "{ctx}: blueprint extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
                )));
            }
            let bp_raw = warp_src
                .files
                .get(&format!("{lookup_key}.yaml"))
                .or_else(|| warp_src.files.get(&format!("{lookup_key}/blueprint.yaml")))
                .ok_or_else(|| {
                    DomainError::validation(format!(
                        "{ctx}: Warp-hosted shared blueprint '{reference}' not found in warp source"
                    ))
                })?;
            let bp_ordered = parse_yaml_mapping_ordered(bp_raw)?;
            let res = expand_blueprint_root(
                &bp_ordered,
                depth,
                &warp_src.files,
                None,
                root_bundle,
                workers,
                worker_extends_origins,
                imports,
                loaded_sources,
                expansion,
                lookup_key,
            );
            expansion.visiting.remove(lookup_key);
            res
        }
        SharedRef::CrossSource { name, .. } => Err(DomainError::validation(format!(
            "{ctx}: cannot resolve cross-source shared blueprint '{name}' offline"
        ))),
    }
}

fn validate_blueprint_scope(
    scope: &CompiledScope,
    workers: &BTreeMap<String, CompiledWorker>,
    foreman_worker: &str,
    max_scope_depth: &mut usize,
    containment_edges: &mut BTreeMap<String, BTreeSet<String>>,
    ctx: &str,
) -> DomainResult<()> {
    *max_scope_depth = (*max_scope_depth).max(scope.depth);
    let scope_worker_key = canonicalize_component_key(&scope.worker);
    if !workers.contains_key(&scope_worker_key) {
        return Err(DomainError::validation(format!(
            "{ctx}: scope worker '{}' does not exist",
            scope.worker
        )));
    }
    if scope.depth > 0 && scope_worker_key == foreman_worker {
        return Err(DomainError::validation(format!(
            "{ctx}: root foreman worker '{foreman_worker}' must not be staffed inside a nested scope"
        )));
    }

    for (stage_name, stage) in &scope.stages {
        let stage_worker_key = canonicalize_component_key(&stage.worker);
        if !workers.contains_key(&stage_worker_key) {
            return Err(DomainError::validation(format!(
                "{ctx}.stages.{stage_name}.worker: worker '{}' does not exist",
                stage.worker
            )));
        }
        if scope.depth > 0 && stage_worker_key == foreman_worker {
            return Err(DomainError::validation(format!(
                "{ctx}.stages.{stage_name}.worker: root foreman worker '{foreman_worker}' must not be staffed inside a nested scope"
            )));
        }
        for (ei, edge) in stage.to.iter().enumerate() {
            if edge.target_stage != "end" && !scope.stages.contains_key(&edge.target_stage) {
                return Err(DomainError::validation(format!(
                    "{ctx}.stages.{stage_name}.to[{ei}]: target '{}' is neither a sibling stage nor 'end'",
                    edge.target_stage
                )));
            }
        }
        if let CompiledStageBody::Scope(sub_scope) = &stage.body {
            let sub_worker_key = canonicalize_component_key(&sub_scope.worker);
            containment_edges
                .entry(scope_worker_key.clone())
                .or_default()
                .insert(sub_worker_key);
            validate_blueprint_scope(
                sub_scope,
                workers,
                foreman_worker,
                max_scope_depth,
                containment_edges,
                &format!("{ctx}.stages.{stage_name}"),
            )?;
        }
    }

    for (ei, edge) in scope.start_to.iter().enumerate() {
        if edge.target_stage == "end" {
            return Err(DomainError::validation(format!(
                "{ctx}.start.to[{ei}]: start transition must never target 'end'"
            )));
        }
        if !scope.stages.contains_key(&edge.target_stage) {
            return Err(DomainError::validation(format!(
                "{ctx}.start.to[{ei}]: target '{}' is not a stage in this scope",
                edge.target_stage
            )));
        }
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for edge in &scope.start_to {
        if visited.insert(edge.target_stage.as_str()) {
            queue.push_back(edge.target_stage.as_str());
        }
    }
    let mut end_reachable = false;
    while let Some(curr) = queue.pop_front() {
        if let Some(stage) = scope.stages.get(curr) {
            for edge in &stage.to {
                if edge.target_stage == "end" {
                    end_reachable = true;
                    break;
                }
                if visited.insert(edge.target_stage.as_str()) {
                    queue.push_back(edge.target_stage.as_str());
                }
            }
        }
        if end_reachable {
            break;
        }
    }
    if !end_reachable {
        return Err(DomainError::validation(format!(
            "{ctx}: 'end' is not reachable from 'start' in blueprint scope"
        )));
    }

    Ok(())
}

fn validate_worker_containment_acyclic(
    containment_edges: &BTreeMap<String, BTreeSet<String>>,
) -> DomainResult<()> {
    let mut all_nodes = BTreeSet::new();
    for (u, vs) in containment_edges {
        all_nodes.insert(u.clone());
        for v in vs {
            if u == v {
                return Err(DomainError::validation(format!(
                    "blueprint worker containment cycle: worker '{u}' directly contains a nested scope staffed by itself"
                )));
            }
            all_nodes.insert(v.clone());
        }
    }

    let mut in_degree: BTreeMap<String, usize> =
        all_nodes.iter().map(|n| (n.clone(), 0usize)).collect();
    for vs in containment_edges.values() {
        for v in vs {
            if let Some(deg) = in_degree.get_mut(v) {
                *deg += 1;
            }
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(n, _)| n.clone())
        .collect();
    let mut processed = 0usize;

    while let Some(u) = queue.pop_front() {
        processed += 1;
        if let Some(vs) = containment_edges.get(&u) {
            for v in vs {
                if let Some(deg) = in_degree.get_mut(v) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(v.clone());
                    }
                }
            }
        }
    }

    if processed != all_nodes.len() {
        return Err(DomainError::validation(
            "blueprint worker containment across nested scopes contains a cycle",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compile_all_automations(
    bundle: &OpenFactoryBundle,
    manifest: &FactoryManifest,
    workers: &BTreeMap<String, CompiledWorker>,
    foreman_worker: &str,
    runners: &BTreeMap<String, CompiledRunner>,
    blueprint: Option<&CompiledBlueprint>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    content: &mut CompiledContentBudget,
) -> DomainResult<BTreeMap<String, CompiledAutomation>> {
    let mut local_raw: BTreeMap<String, RawAutomation> = BTreeMap::new();
    let mut direct_overrides: BTreeMap<String, RawAutomation> = BTreeMap::new();
    let mut extended_shared: BTreeSet<String> = BTreeSet::new();

    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("automations/")
            && let Some(dir_part) = rest.strip_suffix("/automation.md")
        {
            if dir_part.starts_with('@') {
                let Some(without_at) = dir_part.strip_prefix('@') else {
                    continue;
                };
                if parse_shared_import_ref(without_at).is_none() {
                    return Err(DomainError::validation(format!(
                        "{path}: invalid direct-import automation override path"
                    )));
                }
                direct_overrides.insert(
                    dir_part.to_owned(),
                    parse_raw_automation(content, path, true, None)?,
                );
            } else if !dir_part.contains('/') {
                let raw = parse_raw_automation(content, path, false, None)?;
                local_raw.insert(dir_part.to_owned(), raw);
            }
        }
    }

    let mut compiled = BTreeMap::new();
    for (name, raw) in &local_raw {
        let mut visiting = BTreeSet::new();
        let mut ancestors = BTreeSet::new();
        let auto = resolve_automation(
            name,
            name,
            raw,
            false,
            manifest,
            workers,
            foreman_worker,
            runners,
            blueprint,
            &bundle.files,
            imports,
            loaded_sources,
            &mut visiting,
            &mut ancestors,
        )?;
        extended_shared.extend(ancestors);
        content.charge(&auto, &format!("automations/{name}/automation.md"))?;
        compiled.insert(name.clone(), auto);
    }

    let mut matched_overrides = BTreeSet::new();
    for src in loaded_sources.values() {
        for sname in src.selection(SharedKind::Automations).iter() {
            let key = format!("@{}/{sname}", src.alias);
            let spath = format!("automations/{sname}/automation.md");
            let Some(raw_md) = src.input(&spath) else {
                continue;
            };
            if let Some(override_raw) = direct_overrides.get(&key) {
                matched_overrides.insert(key.clone());
                let base_raw = src.raw_automation(&spath, raw_md, &bundle.files)?;
                let merged_raw = merge_raw_automation(&base_raw, override_raw);
                let mut visiting = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let auto = resolve_automation(
                    &key,
                    &key,
                    &merged_raw,
                    true,
                    manifest,
                    workers,
                    foreman_worker,
                    runners,
                    blueprint,
                    &bundle.files,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored,
                )?;
                content.charge(&auto, &format!("automations/{key}/automation.md"))?;
                compiled.insert(key, auto);
            } else if !extended_shared.contains(&key) {
                let base_raw = src.raw_automation(&spath, raw_md, &bundle.files)?;
                let mut visiting = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let auto = resolve_automation(
                    &key,
                    &key,
                    &base_raw,
                    true,
                    manifest,
                    workers,
                    foreman_worker,
                    runners,
                    blueprint,
                    &bundle.files,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored,
                )?;
                content.charge(&auto, &format!("automations/{key}/automation.md"))?;
                compiled.insert(key, auto);
            }
        }
    }

    for ov_key in direct_overrides.keys() {
        if !matched_overrides.contains(ov_key) {
            return Err(DomainError::validation(format!(
                "automations/{ov_key}/automation.md: direct-import override does not match any selected imported automation"
            )));
        }
    }

    Ok(compiled)
}

fn merge_raw_automation(base: &RawAutomation, overlay: &RawAutomation) -> RawAutomation {
    let mut extensions = base.extensions.clone();
    for (k, v) in &overlay.extensions {
        extensions.insert(k.clone(), v.clone());
    }
    let (worker, stage) = if overlay.stage.is_some() {
        (None, overlay.stage.clone())
    } else if overlay.worker.is_some() {
        (overlay.worker.clone(), None)
    } else {
        (base.worker.clone(), base.stage.clone())
    };
    // Nullable overrides: FieldOverride::Null on `model` inherits from `base` (NEVER wipes `base.harness`!).
    // Only FieldOverride::Value on `model` replaces `base.harness`.
    // Sparse `overlay.harness` merges field-by-field with `base.harness`!
    let (model, harness) = if let FieldOverride::Value(m) = &overlay.model {
        (FieldOverride::Value(m.clone()), None)
    } else if let Some(ov_h) = &overlay.harness {
        let merged_h = match &base.harness {
            Some(base_h) => merge_harness_overrides(base_h, ov_h),
            None => ov_h.clone(),
        };
        (FieldOverride::Omitted, Some(merged_h))
    } else {
        (base.model.clone(), base.harness.clone())
    };
    let display_name = match &overlay.display_name {
        FieldOverride::Value(v) => FieldOverride::Value(v.clone()),
        FieldOverride::Omitted | FieldOverride::Null => base.display_name.clone(),
    };
    let runner = match &overlay.runner {
        FieldOverride::Value(v) => FieldOverride::Value(v.clone()),
        FieldOverride::Omitted | FieldOverride::Null => base.runner.clone(),
    };
    RawAutomation {
        extends: base.extends.clone(),
        display_name,
        enabled: overlay.enabled.or(base.enabled),
        worker,
        stage,
        model,
        harness,
        runner,
        secrets: overlay.secrets.clone().or_else(|| base.secrets.clone()),
        mcp_servers: overlay
            .mcp_servers
            .clone()
            .or_else(|| base.mcp_servers.clone()),
        required_repos: overlay
            .required_repos
            .clone()
            .or_else(|| base.required_repos.clone()),
        triggers: overlay.triggers.clone().or_else(|| base.triggers.clone()),
        body: if is_non_empty_string(&overlay.body) {
            overlay.body.clone()
        } else {
            base.body.clone()
        },
        extensions,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_automation(
    canonical_name: &str,
    visit_key: &str,
    raw: &RawAutomation,
    from_import: bool,
    manifest: &FactoryManifest,
    workers: &BTreeMap<String, CompiledWorker>,
    foreman_worker: &str,
    runners: &BTreeMap<String, CompiledRunner>,
    blueprint: Option<&CompiledBlueprint>,
    local_files: &BTreeMap<String, String>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    visiting: &mut BTreeSet<String>,
    ancestors: &mut BTreeSet<String>,
) -> DomainResult<CompiledAutomation> {
    let ctx = format!("automations/{canonical_name}/automation.md");
    if !visiting.insert(visit_key.to_owned()) {
        return Err(DomainError::validation(format!(
            "cyclic automation extends detected involving '{visit_key}'"
        )));
    }
    if visiting.len() > MAX_EXTENDS_DEPTH {
        visiting.remove(visit_key);
        return Err(DomainError::validation(format!(
            "automation extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
        )));
    }

    let effective_raw = match &raw.extends {
        None => raw.clone(),
        Some(SharedRef::Import {
            alias,
            name: base_name,
        }) => {
            if !imports.contains_key(alias) {
                visiting.remove(visit_key);
                return Err(DomainError::validation(format!(
                    "{ctx}: import alias '{alias}' is not declared"
                )));
            }
            let src = loaded_sources.get(alias).ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}: cannot resolve shared automation '{alias}/{base_name}'"
                ))
            })?;
            if let Err(e) = src.check_selected(SharedKind::Automations, base_name, &ctx) {
                visiting.remove(visit_key);
                return Err(e);
            }
            let spath = format!("automations/{base_name}/automation.md");
            let base_md = src.input(&spath).ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}: shared automation '{alias}/{base_name}' not found"
                ))
            })?;
            let base_key = format!("@{alias}/{base_name}");
            ancestors.insert(base_key.clone());
            let base_raw = src.raw_automation(&spath, base_md, local_files)?;
            let mut merged = merge_raw_automation(&base_raw, raw);
            merged.extends = base_raw.extends.clone();
            if merged.extends.is_some() {
                let res = resolve_automation(
                    canonical_name,
                    &base_key,
                    &merged,
                    from_import,
                    manifest,
                    workers,
                    foreman_worker,
                    runners,
                    blueprint,
                    local_files,
                    imports,
                    loaded_sources,
                    visiting,
                    ancestors,
                );
                visiting.remove(visit_key);
                return res;
            }
            merged
        }
        Some(_) => {
            visiting.remove(visit_key);
            return Err(DomainError::validation(format!(
                "{ctx}: cannot resolve external automation extends offline"
            )));
        }
    };
    visiting.remove(visit_key);

    let triggers = effective_raw.triggers.ok_or_else(|| {
        DomainError::validation(format!("{ctx}: automation must declare at least 1 trigger"))
    })?;
    if triggers.is_empty() {
        return Err(DomainError::validation(format!(
            "{ctx}: automation must declare at least 1 trigger"
        )));
    }

    let display_name = match effective_raw.display_name {
        FieldOverride::Value(v) => Some(v),
        FieldOverride::Omitted | FieldOverride::Null => None,
    };
    let enabled = effective_raw.enabled.unwrap_or(true);

    if let Some(stage_name) = effective_raw.stage {
        // Post-merge stage exclusivity invariant: reject ANY inherited or local per-run overrides!
        if effective_raw.worker.is_some()
            || !matches!(effective_raw.model, FieldOverride::Omitted)
            || effective_raw.harness.is_some()
            || !matches!(effective_raw.runner, FieldOverride::Omitted)
            || effective_raw.secrets.is_some()
            || effective_raw.mcp_servers.is_some()
            || effective_raw.required_repos.is_some()
        {
            return Err(DomainError::validation(format!(
                "{ctx}: stage-targeted automation (including inherited fields) must not declare worker, model, harness, runner, secrets, mcpServers, or requiredRepos"
            )));
        }
        let bp = blueprint.ok_or_else(|| {
            DomainError::validation(format!(
                "{ctx}: targeting blueprint stage '{stage_name}' requires factory.yaml to declare a blueprint"
            ))
        })?;
        if !bp.all_stage_names.contains(&stage_name) {
            return Err(DomainError::validation(format!(
                "{ctx}.stage: blueprint stage '{stage_name}' does not exist"
            )));
        }
        return Ok(CompiledAutomation {
            name: canonical_name.to_owned(),
            display_name,
            enabled,
            target: AutomationTarget::Stage { stage: stage_name },
            execution: None,
            runner: None,
            secrets: Vec::new(),
            secrets_override: None,
            mcp_servers: BTreeMap::new(),
            mcp_servers_override: None,
            effective_required_repos: Vec::new(),
            effective_hooks: Vec::new(),
            triggers,
            prompt: effective_raw.body,
            materialized_from_import: from_import,
            extensions: effective_raw.extensions,
        });
    }

    let target_worker_key = match &effective_raw.worker {
        Some(w) => canonicalize_component_key(w),
        None => foreman_worker.to_owned(),
    };
    let target_worker = workers.get(&target_worker_key).ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}.worker: target worker '{target_worker_key}' does not exist"
        ))
    })?;

    let execution = merge_execution_selection(
        target_worker.execution.clone(),
        &effective_raw.model,
        effective_raw.harness.as_ref(),
        &ctx,
    )?;

    let runner = match &effective_raw.runner {
        FieldOverride::Omitted | FieldOverride::Null => target_worker.runner.clone(),
        FieldOverride::Value(r) => Some(r.clone()),
    };
    if let Some(rname) = &runner {
        let rkey = canonicalize_component_key(rname);
        if !runners.contains_key(&rkey) {
            return Err(DomainError::validation(format!(
                "{ctx}.runner: runner '{rname}' does not exist"
            )));
        }
    }

    let secrets_override = effective_raw.secrets.clone();
    let secrets = effective_raw
        .secrets
        .unwrap_or_else(|| target_worker.secrets.clone());
    let mcp_servers_override = effective_raw.mcp_servers.clone();
    let mcp_servers = effective_raw
        .mcp_servers
        .unwrap_or_else(|| target_worker.mcp_servers.clone());

    let mut effective_required_repos = target_worker.required_repos.clone();
    if let Some(auto_repos) = &effective_raw.required_repos {
        for (i, rref) in auto_repos.iter().enumerate() {
            validate_repo_ref_in_factory(manifest, rref, &format!("{ctx}.requiredRepos[{i}]"))?;
            let already_present = effective_required_repos.iter().any(|existing| {
                existing.owner == rref.owner
                    && existing.name == rref.name
                    && existing.code_forge == rref.code_forge
            });
            if !already_present {
                effective_required_repos.push(rref.clone());
            }
        }
    }

    Ok(CompiledAutomation {
        name: canonical_name.to_owned(),
        display_name,
        enabled,
        target: AutomationTarget::Worker {
            worker: target_worker_key,
        },
        execution,
        runner,
        secrets,
        secrets_override,
        mcp_servers,
        mcp_servers_override,
        effective_required_repos,
        effective_hooks: target_worker.effective_hooks.clone(),
        triggers,
        prompt: effective_raw.body,
        materialized_from_import: from_import,
        extensions: effective_raw.extensions,
    })
}

#[allow(clippy::too_many_arguments)]
fn compile_all_scorers(
    bundle: &OpenFactoryBundle,
    scorer_defaults: &ScorerDefaults,
    workers: &BTreeMap<String, CompiledWorker>,
    runners: &BTreeMap<String, CompiledRunner>,
    blueprint: Option<&CompiledBlueprint>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    content: &mut CompiledContentBudget,
) -> DomainResult<BTreeMap<String, CompiledScorer>> {
    let mut local_raw: BTreeMap<String, RawScorer> = BTreeMap::new();
    let mut direct_overrides: BTreeMap<String, RawScorer> = BTreeMap::new();
    let mut extended_shared: BTreeSet<String> = BTreeSet::new();

    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("scorers/")
            && let Some(dir_part) = rest.strip_suffix("/scorer.md")
        {
            if dir_part.starts_with('@') {
                let Some(without_at) = dir_part.strip_prefix('@') else {
                    continue;
                };
                if parse_shared_import_ref(without_at).is_none() {
                    return Err(DomainError::validation(format!(
                        "{path}: invalid direct-import scorer override path"
                    )));
                }
                direct_overrides.insert(
                    dir_part.to_owned(),
                    parse_raw_scorer(content, path, true, None)?,
                );
            } else if !dir_part.contains('/') {
                let raw = parse_raw_scorer(content, path, false, None)?;
                local_raw.insert(dir_part.to_owned(), raw);
            }
        }
    }

    let mut compiled = BTreeMap::new();
    for (slug, raw) in &local_raw {
        let mut visiting = BTreeSet::new();
        let mut ancestors = BTreeSet::new();
        let scorer = resolve_scorer(
            slug,
            slug,
            raw,
            false,
            scorer_defaults,
            workers,
            runners,
            blueprint,
            &bundle.files,
            imports,
            loaded_sources,
            &mut visiting,
            &mut ancestors,
        )?;
        extended_shared.extend(ancestors);
        content.charge(&scorer, &format!("scorers/{slug}/scorer.md"))?;
        compiled.insert(slug.clone(), scorer);
    }

    let mut matched_overrides = BTreeSet::new();
    for src in loaded_sources.values() {
        for sname in src.selection(SharedKind::Scorers).iter() {
            let key = format!("@{}/{sname}", src.alias);
            let spath = format!("scorers/{sname}/scorer.md");
            let Some(raw_md) = src.input(&spath) else {
                continue;
            };
            if let Some(override_raw) = direct_overrides.get(&key) {
                matched_overrides.insert(key.clone());
                let base_raw = src.raw_scorer(&spath, raw_md, &bundle.files)?;
                let merged_raw = merge_raw_scorer(&base_raw, override_raw);
                let mut visiting = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let scorer = resolve_scorer(
                    &key,
                    &key,
                    &merged_raw,
                    true,
                    scorer_defaults,
                    workers,
                    runners,
                    blueprint,
                    &bundle.files,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored,
                )?;
                content.charge(&scorer, &format!("scorers/{key}/scorer.md"))?;
                compiled.insert(key, scorer);
            } else if !extended_shared.contains(&key) {
                let base_raw = src.raw_scorer(&spath, raw_md, &bundle.files)?;
                let mut visiting = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let scorer = resolve_scorer(
                    &key,
                    &key,
                    &base_raw,
                    true,
                    scorer_defaults,
                    workers,
                    runners,
                    blueprint,
                    &bundle.files,
                    imports,
                    loaded_sources,
                    &mut visiting,
                    &mut ignored,
                )?;
                content.charge(&scorer, &format!("scorers/{key}/scorer.md"))?;
                compiled.insert(key, scorer);
            }
        }
    }

    for ov_key in direct_overrides.keys() {
        if !matched_overrides.contains(ov_key) {
            return Err(DomainError::validation(format!(
                "scorers/{ov_key}/scorer.md: direct-import override does not match any selected imported scorer"
            )));
        }
    }

    let mut seen_names = BTreeSet::new();
    for (slug, scorer) in &compiled {
        if !seen_names.insert(scorer.name.clone()) {
            return Err(DomainError::validation(format!(
                "scorers/{slug}/scorer.md: duplicate scorer name '{}'",
                scorer.name
            )));
        }
    }

    Ok(compiled)
}

fn merge_raw_scorer(base: &RawScorer, overlay: &RawScorer) -> RawScorer {
    let mut extensions = base.extensions.clone();
    for (k, v) in &overlay.extensions {
        extensions.insert(k.clone(), v.clone());
    }
    // Nullable override: FieldOverride::Null on `runner` inherits from `base`!
    let runner = match &overlay.runner {
        FieldOverride::Value(v) => FieldOverride::Value(v.clone()),
        FieldOverride::Omitted | FieldOverride::Null => base.runner.clone(),
    };
    RawScorer {
        extends: base.extends.clone(),
        name: overlay.name.clone().or_else(|| base.name.clone()),
        description: match &overlay.description {
            FieldOverride::Omitted => base.description.clone(),
            other => other.clone(),
        },
        target: overlay.target.clone().or_else(|| base.target.clone()),
        output: overlay.output.clone().or_else(|| base.output.clone()),
        labels: overlay.labels.clone().or_else(|| base.labels.clone()),
        passing_score: overlay.passing_score.or(base.passing_score),
        sampling_rate: overlay.sampling_rate.or(base.sampling_rate),
        model: overlay.model.clone().or_else(|| base.model.clone()),
        runner,
        secrets: overlay.secrets.clone().or_else(|| base.secrets.clone()),
        mcp_servers: overlay
            .mcp_servers
            .clone()
            .or_else(|| base.mcp_servers.clone()),
        body: if is_non_empty_string(&overlay.body) {
            overlay.body.clone()
        } else {
            base.body.clone()
        },
        extensions,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_scorer(
    canonical_slug: &str,
    visit_key: &str,
    raw: &RawScorer,
    from_import: bool,
    scorer_defaults: &ScorerDefaults,
    workers: &BTreeMap<String, CompiledWorker>,
    runners: &BTreeMap<String, CompiledRunner>,
    blueprint: Option<&CompiledBlueprint>,
    local_files: &BTreeMap<String, String>,
    imports: &BTreeMap<String, ImportManifest>,
    loaded_sources: &BTreeMap<String, LoadedImportSource>,
    visiting: &mut BTreeSet<String>,
    ancestors: &mut BTreeSet<String>,
) -> DomainResult<CompiledScorer> {
    let ctx = format!("scorers/{canonical_slug}/scorer.md");
    if !visiting.insert(visit_key.to_owned()) {
        return Err(DomainError::validation(format!(
            "cyclic scorer extends detected involving '{visit_key}'"
        )));
    }
    if visiting.len() > MAX_EXTENDS_DEPTH {
        visiting.remove(visit_key);
        return Err(DomainError::validation(format!(
            "scorer extends chain exceeds maximum depth {MAX_EXTENDS_DEPTH}"
        )));
    }

    let eff = match &raw.extends {
        None => raw.clone(),
        Some(SharedRef::Import {
            alias,
            name: base_name,
        }) => {
            if !imports.contains_key(alias) {
                visiting.remove(visit_key);
                return Err(DomainError::validation(format!(
                    "{ctx}: import alias '{alias}' is not declared"
                )));
            }
            let src = loaded_sources.get(alias).ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}: cannot resolve shared scorer '{alias}/{base_name}'"
                ))
            })?;
            if let Err(e) = src.check_selected(SharedKind::Scorers, base_name, &ctx) {
                visiting.remove(visit_key);
                return Err(e);
            }
            let spath = format!("scorers/{base_name}/scorer.md");
            let base_md = src.input(&spath).ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}: shared scorer '{alias}/{base_name}' not found"
                ))
            })?;
            let base_key = format!("@{alias}/{base_name}");
            ancestors.insert(base_key.clone());
            let base_raw = src.raw_scorer(&spath, base_md, local_files)?;
            let mut merged = merge_raw_scorer(&base_raw, raw);
            merged.extends = base_raw.extends.clone();
            if merged.extends.is_some() {
                let res = resolve_scorer(
                    canonical_slug,
                    &base_key,
                    &merged,
                    from_import,
                    scorer_defaults,
                    workers,
                    runners,
                    blueprint,
                    local_files,
                    imports,
                    loaded_sources,
                    visiting,
                    ancestors,
                );
                visiting.remove(visit_key);
                return res;
            }
            merged
        }
        Some(_) => {
            visiting.remove(visit_key);
            return Err(DomainError::validation(format!(
                "{ctx}: cannot resolve external scorer extends offline"
            )));
        }
    };
    visiting.remove(visit_key);

    let scorer_name = eff
        .name
        .ok_or_else(|| DomainError::validation(format!("{ctx}: scorer requires 'name'")))?;

    if !is_non_empty_string(&eff.body) {
        return Err(DomainError::validation(format!(
            "{ctx}: scorer rubric body must be non-empty"
        )));
    }

    let target = eff.target.ok_or_else(|| {
        DomainError::validation(format!(
            "{ctx}: scorer must declare one of 'workers', 'stages', or 'scopeMode'"
        ))
    })?;

    match &target {
        ScorerTarget::Workers { workers: wlist } => {
            for w in wlist {
                let wkey = canonicalize_component_key(w);
                if !workers.contains_key(&wkey) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.workers: worker '{w}' does not exist"
                    )));
                }
            }
        }
        ScorerTarget::Stages { stages: slist } => {
            let bp = blueprint.ok_or_else(|| {
                DomainError::validation(format!(
                    "{ctx}.stages: targeting blueprint stages requires factory.yaml to declare a blueprint"
                ))
            })?;
            for s in slist {
                if !bp.all_stage_names.contains(s) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.stages: blueprint stage '{s}' does not exist"
                    )));
                }
            }
        }
        ScorerTarget::Task => {}
    }

    let labels = eff
        .labels
        .ok_or_else(|| DomainError::validation(format!("{ctx}: scorer requires 'labels'")))?;
    let passing_score = eff
        .passing_score
        .ok_or_else(|| DomainError::validation(format!("{ctx}: scorer requires 'passingScore'")))?;
    validate_scorer_label_partition(&labels, passing_score, &ctx)?;

    // STRICT ISOLATION: Scorer inherits model/runner/secrets/mcpServers ONLY from `scorerDefaults`,
    // NEVER from `workerDefaults`!
    let model = eff.model.or_else(|| scorer_defaults.model.clone());
    let default_runner = match &scorer_defaults.runner {
        FieldOverride::Value(r) => Some(r.clone()),
        FieldOverride::Omitted | FieldOverride::Null => None,
    };
    let runner = match &eff.runner {
        FieldOverride::Value(r) => Some(r.clone()),
        FieldOverride::Omitted | FieldOverride::Null => default_runner,
    };
    if let Some(rname) = &runner {
        let rkey = canonicalize_component_key(rname);
        if !runners.contains_key(&rkey) {
            return Err(DomainError::validation(format!(
                "{ctx}.runner: runner '{rname}' does not exist"
            )));
        }
    }
    let secrets = eff
        .secrets
        .or_else(|| scorer_defaults.secrets.clone())
        .unwrap_or_default();
    let mcp_servers = eff
        .mcp_servers
        .or_else(|| scorer_defaults.mcp_servers.clone())
        .unwrap_or_default();

    Ok(CompiledScorer {
        slug: canonical_slug.to_owned(),
        name: scorer_name,
        description: match eff.description {
            FieldOverride::Value(s) => Some(s),
            FieldOverride::Omitted | FieldOverride::Null => None,
        },
        target,
        output: eff.output.unwrap_or_else(|| "classification".to_owned()),
        labels,
        passing_score,
        sampling_rate: eff.sampling_rate.unwrap_or(100.0),
        model,
        runner,
        secrets,
        mcp_servers,
        rubric: eff.body,
        materialized_from_import: from_import,
        extensions: eff.extensions,
    })
}

fn compile_all_benchmarks(
    bundle: &OpenFactoryBundle,
    workers: &BTreeMap<String, CompiledWorker>,
    runners: &BTreeMap<String, CompiledRunner>,
    blueprint: Option<&CompiledBlueprint>,
) -> DomainResult<BTreeMap<String, CompiledBenchmarkSuite>> {
    let mut suite_files: BTreeMap<String, String> = BTreeMap::new();
    let mut task_files_by_suite: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for (path, content) in &bundle.files {
        if let Some(rest) = path.strip_prefix("benchmarks/") {
            if let Some(suite_slug) = rest.strip_suffix("/suite.yaml")
                && !suite_slug.contains('/')
            {
                suite_files.insert(suite_slug.to_owned(), content.clone());
            } else if let Some((suite_slug, tail)) = rest.split_once("/tasks/")
                && !suite_slug.contains('/')
                && let Some(task_slug) = tail.strip_suffix(".yaml")
                && !task_slug.contains('/')
            {
                task_files_by_suite
                    .entry(suite_slug.to_owned())
                    .or_default()
                    .insert(task_slug.to_owned(), content.clone());
            }
        }
    }

    for orphan_suite in task_files_by_suite.keys() {
        if !suite_files.contains_key(orphan_suite) {
            return Err(DomainError::validation(format!(
                "benchmarks/{orphan_suite}: task files exist without 'benchmarks/{orphan_suite}/suite.yaml'"
            )));
        }
    }

    let mut compiled = BTreeMap::new();
    let mut seen_names = BTreeSet::new();
    for (slug, raw_yaml) in &suite_files {
        let empty = BTreeMap::new();
        let tasks = task_files_by_suite.get(slug).unwrap_or(&empty);
        let suite = parse_benchmark_suite(slug, raw_yaml, tasks)?;
        let ctx = format!("benchmarks/{slug}/suite.yaml");

        if !seen_names.insert(suite.name.clone()) {
            return Err(DomainError::validation(format!(
                "{ctx}.name: duplicate benchmark suite name '{}'",
                suite.name
            )));
        }

        match &suite.target {
            BenchmarkTarget::Worker { worker: w } => {
                let wkey = canonicalize_component_key(w);
                if !workers.contains_key(&wkey) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.worker: worker '{w}' does not exist"
                    )));
                }
            }
            BenchmarkTarget::Stage { stage: s } => {
                let bp = blueprint.ok_or_else(|| {
                    DomainError::validation(format!(
                        "{ctx}.stage: targeting stage '{s}' requires factory.yaml to declare a blueprint"
                    ))
                })?;
                if !bp.all_stage_names.contains(s) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.stage: blueprint stage '{s}' does not exist"
                    )));
                }
            }
            BenchmarkTarget::Task => {}
        }

        if let Some(cs) = &suite.correctness_scorer
            && let Some(rname) = &cs.runner
        {
            let rkey = canonicalize_component_key(rname);
            if !runners.contains_key(&rkey) {
                return Err(DomainError::validation(format!(
                    "{ctx}.correctnessScorer.runner: runner '{rname}' does not exist"
                )));
            }
        }

        for (ci, cfg) in suite.configurations.iter().enumerate() {
            for (wi, wo) in cfg.workers.iter().enumerate() {
                let wkey = canonicalize_component_key(&wo.worker);
                if !workers.contains_key(&wkey) {
                    return Err(DomainError::validation(format!(
                        "{ctx}.configurations[{ci}].workers[{wi}]: worker '{}' does not exist",
                        wo.worker
                    )));
                }
            }
        }

        compiled.insert(slug.clone(), suite);
    }

    Ok(compiled)
}

// =============================================================================
// 15. Unit Tests & Property-Based Verification (proptest)
// =============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use proptest::prelude::*;

    fn minimal_factory_yaml() -> &'static str {
        r#"
schemaVersion: "0.2.0"
name: "Acme Engineering Factory"
repositories:
  - owner: acme
    name: core-app
workerDefaults:
  model: claude-sonnet-4-5
"#
    }

    fn minimal_foreman_md() -> &'static str {
        r#"---
workerRole: foreman
description: Coordinates factory runs
---
You are the foreman.
"#
    }

    fn minimal_bundle() -> OpenFactoryBundle {
        OpenFactoryBundle::new()
            .with_file("factory.yaml", minimal_factory_yaml())
            .with_file("workers/foreman/worker.md", minimal_foreman_md())
    }

    #[test]
    fn compiles_minimal_valid_factory_with_deterministic_hash() {
        let b1 = minimal_bundle();
        let b2 = minimal_bundle();
        let c1 = compile_open_factory(&b1).unwrap();
        let c2 = compile_open_factory(&b2).unwrap();

        assert_eq!(c1.schema_version, "0.2.0");
        assert_eq!(c1.foreman_worker, "foreman");
        assert_eq!(c1.workers.len(), 1);
        assert_eq!(c1.effective_hash.len(), 64);
        assert_eq!(c1.effective_hash, c2.effective_hash);
        assert!(resolve_compiled_worker(&c1, "foreman").is_some());
    }

    #[test]
    fn portable_bundle_uses_only_selected_inputs_and_has_a_stable_policy_snapshot() {
        let manifest = format!(
            r#"{}
hooks:
  - format: cobordum
    path: policy
    repository: {{owner: acme, name: core-app}}
    strict: true
blueprint:
  worker: foreman
  start: {{to: work}}
  stages:
    work:
      worker: foreman
      prompt: {{file: custom/brief.in}}
      to: review
    review:
      extends: corp/review
      to: end
"#,
            minimal_factory_yaml()
        );
        let shared = OpenFactoryBundle::new()
            .with_file("package/blueprints/review.yml",
                "worker: reviewer\nstart: {to: audit}\nstages:\n  audit:\n    worker: reviewer\n    prompt: {file: brief.txt}\n    to: end\n")
            .with_file("package/brief.txt", "Shared review prompt")
            .with_file("package/skills/selected/SKILL.md", "---\nname: selected\n---\nSelected instructions")
            .with_file("package/skills/unselected/SKILL.md", "---\nname: unselected\n---\nPRIVATE")
            .with_file("package/blueprints/unused.yaml", "PRIVATE")
            .with_file("package/.env", "PRIVATE")
            .with_file("brief.txt", "PRIVATE");
        let bundle = minimal_bundle()
            .with_file("factory.yaml", manifest)
            .with_file("custom/brief.in", "Work on this")
            .with_file(
                "workers/reviewer/worker.md",
                "---\nworkerRole: review\n---\nReview.",
            )
            .with_file("policy/hooks.json", r#"{"decision":"allow"}"#)
            .with_file("policy/notes.txt", "PRIVATE")
            .with_file("brief.txt", "PRIVATE")
            .with_file(".env", "PRIVATE")
            .with_file(
                "imports/corp.yml",
                "source: acme/shared\npath: package\nskills: {include: [selected]}\n",
            )
            .with_imported_source("corp", shared)
            .with_imported_source("other", OpenFactoryBundle::new().with_file("x", "PRIVATE"));
        let original = compile_open_factory(&bundle).unwrap();
        let (mut portable, compiled) = bundle.compile_for_execution().unwrap();
        assert_eq!(compiled, original);
        assert_eq!(compile_open_factory(&portable).unwrap(), compiled);
        assert!(
            !serde_json::to_string(&portable)
                .unwrap()
                .contains("PRIVATE")
        );
        assert_eq!(portable.imported_sources.len(), 1);
        assert_eq!(portable.imported_sources["corp"].files.len(), 3);
        assert_eq!(portable.files.len(), 6);
        let hook = &compiled.effective_factory_hooks[0];
        portable.files.insert(
            "policy/hooks.json".to_owned(),
            r#"{"decision":"deny"}"#.to_owned(),
        );
        assert_ne!(
            compile_open_factory(&portable).unwrap().effective_hash,
            compiled.effective_hash
        );
        assert_eq!(
            hook.policy_file(&compiled.hook_files).unwrap().1,
            r#"{"decision":"allow"}"#
        );
    }

    #[test]
    fn portable_bundle_resolves_runner_in_shared_settings_and_preserves_local_precedence() {
        let runner = "platform: {os: macos, arch: aarch64, mac: {version: \"15.2\"}}\n";
        let shared = OpenFactoryBundle::new()
            .with_file("settings/defaults.yaml", "workerDefaults: {model: sample, runner: ci}\nscorerDefaults: {runner: ci}\n")
            .with_file("runners/ci.yaml", runner)
            .with_file("runners/unused.yaml", "PRIVATE")
            .with_file("warp-factory-component-exports.yaml",
                "schemaVersion: \"0.2.0\"\nbundles:\n  baseline:\n    settings: [defaults]\n    runners: [ci]\n");
        let bundle = minimal_bundle()
            .with_file(
                "factory.yaml",
                "schemaVersion: \"0.2.0\"\nname: Fixture\nrepositories: [{owner: acme, name: demo}]\nextends: team1/defaults\n",
            )
            .with_file(
                "imports/team1.yaml",
                "source: acme/shared\nbundles: [baseline]\n",
            )
            .with_imported_source("team1", shared);
        let (portable, compiled) = bundle.compile_for_execution().unwrap();
        assert_eq!(portable.imported_sources["team1"].files.len(), 3);
        assert_eq!(
            compiled.effective_worker_defaults.runner,
            FieldOverride::Value("team1/ci".to_owned())
        );
        assert_eq!(
            compiled.effective_scorer_defaults.runner,
            FieldOverride::Value("team1/ci".to_owned())
        );
        let local = compile_open_factory(&portable.with_file("runners/ci.yaml", runner)).unwrap();
        assert_eq!(
            local.effective_worker_defaults.runner,
            FieldOverride::Value("ci".to_owned())
        );
    }

    #[test]
    fn skill_names_are_unique_within_one_scope() {
        let skill = |body: &str| format!("---\nname: same\n---\n{body}\n");
        let rejected = |bundle: &OpenFactoryBundle, paths: [&str; 2]| {
            let message = compile_open_factory(bundle).unwrap_err().message;
            assert!(message.contains("duplicate skill name 'same'"), "{message}");
            assert!(paths.iter().all(|p| message.contains(p)), "{message}");
        };
        for scope in ["skills", "workers/foreman/skills"] {
            let paths = ["a", "b"].map(|dir| format!("{scope}/{dir}/SKILL.md"));
            let bundle = minimal_bundle()
                .with_file(&paths[0], skill("First"))
                .with_file(&paths[1], skill("Second"));
            rejected(&bundle, [&paths[0], &paths[1]]);
        }

        let source = |dir: &str| {
            OpenFactoryBundle::new().with_file(format!("skills/{dir}/SKILL.md"), skill("Shared"))
        };
        let import = "source: acme/shared\nskills: {include: [\"*\"]}\n";
        let one = minimal_bundle().with_file("imports/corp.yaml", import);
        let within = one.clone().with_imported_source(
            "corp",
            source("a").with_file("skills/b/SKILL.md", skill("Again")),
        );
        rejected(
            &within,
            ["@corp/skills/a/SKILL.md", "@corp/skills/b/SKILL.md"],
        );
        let across = one
            .with_file("imports/other.yaml", import)
            .with_imported_source("corp", source("a"))
            .with_imported_source("other", source("b"));
        rejected(
            &across,
            ["@corp/skills/a/SKILL.md", "@other/skills/b/SKILL.md"],
        );

        // A narrower scope still replaces a wider one, which also settles a clash of imports.
        let layered = across
            .with_file("skills/own/SKILL.md", skill("Factory"))
            .with_file("workers/foreman/skills/own/SKILL.md", skill("Worker"));
        let compiled = compile_open_factory(&layered).unwrap();
        assert_eq!(compiled.skills["same"].body, "Factory\n");
        let worker = &compiled.workers["foreman"];
        assert_eq!(worker.effective_skills["same"].body, "Worker\n");
    }

    #[test]
    fn shared_components_find_bare_names_in_their_own_source() {
        let runner = "platform: {os: linux, linux: {dockerImage: debian}}\n";
        let shared = OpenFactoryBundle::new()
            .with_file("runners/ci.yaml", runner)
            .with_file(
                "workers/rev/worker.md",
                "---\nworkerRole: review\nrunner: ci\nspawnableBy: [helper]\n---\nReview.\n",
            )
            .with_file(
                "workers/helper/worker.md",
                "---\nworkerRole: custom\n---\nHelp.\n",
            )
            .with_file(
                "automations/nightly/automation.md",
                "---\nworker: rev\nrunner: ci\ntriggers: [{provider: github, event: push}]\n---\nRun.\n",
            )
            .with_file(
                "scorers/quality/scorer.md",
                "---\nname: Quality\nworkers: [rev]\nrunner: ci\nlabels: [{value: pass, score: 1.0}, {value: fail, score: 0.0}]\npassingScore: 0.5\n---\nGrade.\n",
            );
        let bundle = minimal_bundle()
            .with_file(
                "imports/corp.yaml",
                "source: acme/shared\nworkers: {include: [\"*\"]}\nrunners: {include: [ci]}\nautomations: {include: [nightly]}\nscorers: {include: [quality]}\n",
            )
            // Each kind of component also reads its shared file as an inherited base.
            .with_file("workers/dev/worker.md", "---\nextends: corp/rev\n---\n")
            .with_file(
                "automations/own/automation.md",
                "---\nextends: corp/nightly\n---\n",
            )
            .with_file(
                "scorers/own/scorer.md",
                "---\nextends: corp/quality\nname: Own\n---\n",
            )
            .with_file(
                "automations/direct/automation.md",
                "---\nworker: corp/rev\ntriggers: [{provider: github, event: tag}]\n---\nRun.\n",
            )
            .with_imported_source("corp", shared);

        let expect = |compiled: &CompiledOpenFactory, runner: &str, worker: &str| {
            assert_eq!(compiled.workers["dev"].runner.as_deref(), Some(runner));
            assert_eq!(
                compiled.workers["@corp/rev"].runner.as_deref(),
                Some(runner)
            );
            assert_eq!(
                compiled.workers["dev"].spawnable_by,
                Some(vec!["corp/helper".to_owned()])
            );
            let automation = &compiled.automations["own"];
            assert_eq!(automation.runner.as_deref(), Some(runner));
            assert_eq!(
                automation.target,
                AutomationTarget::Worker {
                    worker: canonicalize_component_key(worker)
                }
            );
            let scorer = &compiled.scorers["own"];
            assert_eq!(scorer.runner.as_deref(), Some(runner));
            assert_eq!(
                scorer.target,
                ScorerTarget::Workers {
                    workers: vec![worker.to_owned()]
                }
            );
        };
        let (portable, compiled) = bundle.clone().compile_for_execution().unwrap();
        expect(&compiled, "corp/ci", "corp/rev");
        assert!(
            portable.imported_sources["corp"]
                .files
                .contains_key("runners/ci.yaml")
        );

        // Without the local extensions, the shared files themselves are materialized.
        let mut standalone = bundle.clone();
        standalone.files.retain(|path, _| {
            !path.ends_with("own/automation.md") && !path.ends_with("own/scorer.md")
        });
        let compiled = compile_open_factory(&standalone).unwrap();
        assert_eq!(
            compiled.automations["@corp/nightly"].runner.as_deref(),
            Some("corp/ci")
        );
        assert_eq!(
            compiled.scorers["@corp/quality"].runner.as_deref(),
            Some("corp/ci")
        );

        // As with shared settings and blueprints, a component of the consumer takes precedence.
        let local = bundle.with_file("runners/ci.yaml", runner).with_file(
            "workers/rev/worker.md",
            "---\nworkerRole: review\n---\nMine.\n",
        );
        expect(&compile_open_factory(&local).unwrap(), "ci", "rev");
    }

    #[test]
    fn extending_a_shared_component_keeps_it_available_to_the_others() {
        let runner = "platform: {os: linux, linux: {dockerImage: debian}}\n";
        let shared = OpenFactoryBundle::new()
            .with_file("runners/ci.yaml", runner)
            .with_file(
                "workers/rev/worker.md",
                "---\nrunner: ci\nspawnableBy: [helper]\n---\nReview.\n",
            )
            .with_file("workers/helper/worker.md", "---\n---\nHelp.\n")
            .with_file(
                "workers/bare/worker.md",
                "---\nworkerRole: foreman\n---\nLead.\n",
            )
            .with_file(
                "automations/nightly/automation.md",
                "---\nworker: rev\ntriggers: [{provider: github, event: push}]\n---\nRun.\n",
            )
            .with_file(
                "automations/lead/automation.md",
                "---\nworker: bare\ntriggers: [{provider: github, event: tag}]\n---\nRun.\n",
            );
        let import = |automations: &str| {
            minimal_bundle()
                .with_file(
                    "imports/corp.yaml",
                    format!("source: acme/shared\nworkers: {{include: [\"*\"], exclude: [bare]}}\nrunners: {{include: [\"*\"]}}\nautomations: {{include: [{automations}]}}\n"),
                )
                .with_imported_source("corp", shared.clone())
        };
        let plain = compile_open_factory(&import("nightly")).unwrap();
        assert!(plain.workers.contains_key("@corp/rev"));

        // Local extensions of the worker, of the worker that may start it, and of its runner.
        let extended = import("nightly")
            .with_file("workers/dev/worker.md", "---\nextends: corp/rev\n---\n")
            .with_file("workers/aid/worker.md", "---\nextends: corp/helper\n---\n")
            .with_file("runners/own.yaml", "extends: corp/ci\n");
        let compiled = compile_open_factory(&extended).unwrap();
        assert_eq!(
            compiled.automations["@corp/nightly"],
            plain.automations["@corp/nightly"]
        );
        for name in ["@corp/rev", "@corp/helper"] {
            assert_eq!(compiled.workers[name], plain.workers[name]);
        }
        assert!(compiled.runners.contains_key("@corp/ci"));

        // A name that the local component replaces must not bring the base back. Here that
        // base would be a second foreman.
        let replaced = import("lead")
            .with_file(
                "imports/corp.yaml",
                "source: acme/shared\nworkers: {include: [bare]}\nautomations: {include: [lead]}\n",
            )
            .with_file(
                "workers/foreman/worker.md",
                "---\nextends: corp/bare\n---\n",
            )
            .with_file(
                "automations/own/automation.md",
                "---\nextends: corp/lead\nworker: foreman\n---\n",
            );
        let compiled = compile_open_factory(&replaced).unwrap();
        assert!(!compiled.workers.contains_key("@corp/bare"));
    }

    #[test]
    fn layered_settings_diamonds_are_read_once_and_keep_their_precedence() {
        let factory = |extends: &str| {
            minimal_bundle()
                .with_file(
                    "factory.yaml",
                    format!("schemaVersion: \"0.2.0\"\nname: Diamond\nrepositories: [{{owner: acme, name: app}}]\nextends: {extends}\nworkerDefaults: {{model: sample}}\n"),
                )
                .with_file("imports/corp.yaml", "source: acme/shared\n")
        };
        // Every path through the layers would be 3^15 blocks.
        let mut layers = OpenFactoryBundle::new();
        for layer in 0..MAX_EXTENDS_DEPTH {
            for i in 0..3 {
                let parents = if layer + 1 < MAX_EXTENDS_DEPTH {
                    let next = layer + 1;
                    format!("extends: [s{next}-0, s{next}-1, s{next}-2]\n")
                } else {
                    String::new()
                };
                layers = layers.with_file(
                    format!("settings/s{layer}-{i}.yaml"),
                    format!("{parents}secrets: [KEY_{layer}_{i}]\n"),
                );
            }
        }
        let deepest = factory("corp/s0-0").with_imported_source("corp", layers.clone());
        let compiled = compile_open_factory(&deepest).unwrap();
        assert_eq!(compiled.effective_secrets, ["KEY_0_0"]);

        // The limit also holds on a path that reaches an already finished subtree.
        for extends in ["corp/top", "[corp/s0-0, corp/top]", "[corp/top, corp/s0-0]"] {
            let deeper = factory(extends).with_imported_source(
                "corp",
                layers
                    .clone()
                    .with_file("settings/top.yaml", "extends: s0-0\n"),
            );
            let message = compile_open_factory(&deeper).unwrap_err().message;
            assert!(message.contains("exceeds maximum depth 16"), "{message}");
        }

        // `right` applies `base` again after `left`, so the base value wins there.
        let diamond = OpenFactoryBundle::new()
            .with_file("settings/base.yaml", "secrets: [BASE]\nintegrations: []\n")
            .with_file("settings/left.yaml", "extends: base\nsecrets: [LEFT]\nmcpServers: {docs: {url: \"https://left.example\"}}\n")
            .with_file("settings/right.yaml", "extends: base\n")
            .with_file("settings/both.yaml", "extends: [left, right]\n");
        for (extends, secret) in [
            ("corp/both", "BASE"),
            ("[corp/left, corp/right]", "BASE"),
            ("[corp/right, corp/left]", "LEFT"),
        ] {
            let bundle = factory(extends).with_imported_source("corp", diamond.clone());
            let compiled = compile_open_factory(&bundle).unwrap();
            assert_eq!(compiled.effective_secrets, [secret], "{extends}");
            assert!(compiled.effective_mcp_servers.contains_key("docs"));
        }
    }

    #[test]
    fn repeated_shared_stages_are_rejected_before_their_scopes_expand() {
        // Each level extends the next one eight times. Full expansion would be 8^8 scopes.
        let levels = |stages: usize, name: &dyn Fn(usize, usize) -> String| {
            let mut shared = OpenFactoryBundle::new();
            for level in 0..MAX_BLUEPRINT_SCOPE_DEPTH {
                let mut blueprint = format!(
                    "worker: w{level}\nstart: {{to: {}}}\nstages:\n",
                    name(level, 0)
                );
                for i in 0..stages {
                    let body = if level + 1 < MAX_BLUEPRINT_SCOPE_DEPTH {
                        format!("extends: b{}", level + 1)
                    } else {
                        format!("worker: w{level}, prompt: Work")
                    };
                    blueprint.push_str(&format!("  {}: {{{body}, to: end}}\n", name(level, i)));
                }
                shared = shared.with_file(format!("blueprints/b{level}.yaml"), blueprint);
            }
            let mut bundle = minimal_bundle()
                .with_file(
                    "factory.yaml",
                    format!(
                        "{}blueprint:\n  worker: foreman\n  start: {{to: top}}\n  stages:\n    top: {{extends: corp/b0, to: end}}\n",
                        minimal_factory_yaml()
                    ),
                )
                .with_file("imports/corp.yaml", "source: acme/shared\n")
                .with_imported_source("corp", shared);
            for level in 0..MAX_BLUEPRINT_SCOPE_DEPTH {
                bundle = bundle.with_file(
                    format!("workers/w{level}/worker.md"),
                    "---\nworkerRole: custom\n---\nWork.\n",
                );
            }
            bundle
        };
        let wide = levels(8, &|level, i| format!("s{level}-{i}"));
        let message = compile_open_factory(&wide).unwrap_err().message;
        assert!(
            message.contains("@corp/blueprints/b7.stages.s7-0: duplicate stage name 's7-0'"),
            "{message}"
        );

        let nested = levels(1, &|level, _| format!("s{level}"));
        let blueprint = compile_open_factory(&nested).unwrap().blueprint.unwrap();
        assert_eq!(blueprint.max_scope_depth, MAX_BLUEPRINT_SCOPE_DEPTH);
        assert_eq!(
            blueprint.all_stage_names,
            BTreeSet::from(
                ["top", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"].map(String::from)
            )
        );
    }

    #[test]
    fn copies_of_shared_content_count_toward_the_compiled_size() {
        const MIB: usize = 1024 * 1024;
        let big = "x".repeat(MIB);
        let many = |bundle: OpenFactoryBundle, dir: &str, file: &str, text: &str| {
            (0..70).fold(bundle, |b, i| {
                b.with_file(
                    format!("{dir}/c{i}/{file}"),
                    text.replace("{i}", &i.to_string()),
                )
            })
        };
        let worker = "---\nworkerRole: custom\n---\nWork.\n";
        let push = "triggers: [{provider: github, event: push}]";
        let with_blueprint = |prompt: &str| {
            let stages: String = (0..200)
                .map(|i| {
                    format!("    s{i}: {{worker: foreman, prompt: {{file: brief.md}}, to: end}}\n")
                })
                .collect();
            minimal_bundle()
                .with_file(
                    "factory.yaml",
                    format!(
                        "{}blueprint:\n  worker: foreman\n  start: {{to: s0}}\n  stages:\n{stages}",
                        minimal_factory_yaml()
                    ),
                )
                .with_file("brief.md", prompt)
        };
        let shared = |select: &str, path: &str, frontmatter: &str| {
            minimal_bundle()
                .with_file(
                    "imports/corp.yaml",
                    format!("source: acme/shared\n{select}: {{include: [base]}}\n"),
                )
                .with_imported_source(
                    "corp",
                    OpenFactoryBundle::new()
                        .with_file(path, format!("---\n{frontmatter}\n---\n{big}\n")),
                )
        };
        let scorer = "name: Base\nscopeMode: task\nlabels: [{value: pass, score: 1.0}, {value: fail, score: 0.0}]\npassingScore: 0.5";
        let secret = "K".repeat(MIB);
        for (ctx, bundle) in [
            ("factory.yaml.blueprint.stages.s", with_blueprint(&big)),
            (
                "workers/c",
                many(
                    minimal_bundle().with_file("skills/big/SKILL.md", format!("---\n---\n{big}")),
                    "workers",
                    "worker.md",
                    worker,
                ),
            ),
            (
                "workers/c",
                many(
                    shared("workers", "workers/base/worker.md", "workerRole: custom"),
                    "workers",
                    "worker.md",
                    "---\nextends: corp/base\n---\n",
                ),
            ),
            (
                "automations/c",
                many(
                    shared("automations", "automations/base/automation.md", push),
                    "automations",
                    "automation.md",
                    "---\nextends: corp/base\n---\n",
                ),
            ),
            (
                "automations/c",
                many(
                    minimal_bundle().with_file(
                        "workers/foreman/worker.md",
                        format!("---\nworkerRole: foreman\nsecrets: [{secret}]\n---\nLead.\n"),
                    ),
                    "automations",
                    "automation.md",
                    &format!("---\n{push}\n---\nRun.\n"),
                ),
            ),
            (
                "scorers/c",
                many(
                    shared("scorers", "scorers/base/scorer.md", scorer),
                    "scorers",
                    "scorer.md",
                    "---\nextends: corp/base\nname: S{i}\n---\n",
                ),
            ),
        ] {
            let message = compile_open_factory(&bundle).unwrap_err().message;
            assert!(message.starts_with(ctx), "{message}");
            assert!(
                message.contains("compiled factory content exceeds maximum of 67108864 bytes"),
                "{message}"
            );
        }

        let small = compile_open_factory(&with_blueprint("Do the work.")).unwrap();
        assert_eq!(small.blueprint.unwrap().all_stage_names.len(), 200);
    }

    #[test]
    fn yaml_aliases_cannot_multiply_long_text() {
        let document = |len: usize, uses: usize| {
            let text = "x".repeat(len);
            format!("a: &a {text}\nb: [{}]\n", vec!["*a"; uses].join(", "))
        };
        let message = parse_yaml_mapping_strict(&document(10_000, 200))
            .unwrap_err()
            .message;
        assert!(message.contains("add more than 1048576 bytes"), "{message}");
        let map = parse_yaml_mapping_strict(&document(10_000, 100)).unwrap();
        assert_eq!(map["b"].as_array().unwrap().len(), 100);
    }

    #[test]
    fn rejects_empty_benchmarks_and_invalid_schedule_values() {
        for tasks in ["", "tasks: []"] {
            let suite = format!("name: Empty\nworker: foreman\n{tasks}\n");
            let bundle = minimal_bundle().with_file("benchmarks/empty/suite.yaml", suite);
            assert!(
                compile_open_factory(&bundle)
                    .unwrap_err()
                    .message
                    .contains(".tasks")
            );
        }
        for cron in [
            "88 66 44 14 99",
            "ab cd ef gh ij",
            "@every nonsense",
            "@every 0s",
        ] {
            assert!(!is_valid_inline_cron(cron), "{cron}");
        }
        for cron in ["0 2 * * *", "@daily", "@every 2h30m"] {
            assert!(is_valid_inline_cron(cron), "{cron}");
        }
    }

    #[test]
    fn rejects_duplicate_yaml_mapping_keys_and_yaml_alias_bomb() {
        assert!(parse_yaml_mapping_strict("a: 1\na: 2\n").is_err());
        assert!(parse_yaml_mapping_strict("outer:\n  k: 1\n  k: 2\n").is_err());
        assert!(parse_yaml_mapping_strict("items:\n  - { x: 1, x: 2 }\n").is_err());

        // Billion-laughs YAML alias bomb must fail closed immediately on node budget!
        let bomb = r#"
a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
"#;
        let err = parse_yaml_mapping_strict(bomb).unwrap_err();
        assert!(
            err.message.contains("maximum node limit") || err.message.contains("alias bomb"),
            "unexpected error: {}",
            err.message
        );

        let mut b = minimal_bundle();
        b.files.insert(
            "factory.yaml".to_owned(),
            format!("{}\nname: Duplicate\n", minimal_factory_yaml()),
        );
        let err2 = compile_open_factory(&b).unwrap_err();
        assert!(err2.message.contains("duplicate YAML mapping key"));
    }

    #[test]
    fn stage_and_gate_names_cannot_alias_a_scoped_answer() {
        let yaml = r#"
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        approval: {prompt: "Proceed?", outputs: "yes | no"}
      to: end
"#;
        for invalid in [
            yaml.replace("plan", "plan:review"),
            yaml.replace("approval", "plan:approval"),
        ] {
            let manifest = format!("{}\n{invalid}", minimal_factory_yaml());
            let err = compile_open_factory(&minimal_bundle().with_file("factory.yaml", manifest))
                .unwrap_err();
            assert!(
                err.message.contains("name") && err.message.contains("':'"),
                "{err}"
            );
        }
        assert!(!is_valid_gate_override_name("plan:approval"));
    }

    #[test]
    fn preserves_declared_blueprint_gate_order_and_gate_override_order() {
        let factory_bp = r#"
schemaVersion: "0.2.0"
name: Ordered Gates Factory
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  worker: foreman
  start:
    to: release
  stages:
    release:
      worker: foreman
      prompt: Ship release
      gates:
        zeta_security_review:
          prompt: Security sign-off?
          outputs: ok | block
        alpha_deploy_confirm:
          when: touches prod
          prompt: Deploy to prod?
          outputs: yes | no
        middle_qa_signoff:
          prompt: QA ok?
          outputs: pass | fail
      to: end
"#;
        let compiled =
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", factory_bp)).unwrap();
        let gates = &compiled.blueprint.unwrap().root.stages["release"].gates;
        let names: Vec<&str> = gates.iter().map(|g| g.name.as_str()).collect();
        // Exact YAML order preserved (NOT alphabetical alpha/middle/zeta!)
        assert_eq!(
            names,
            vec![
                "zeta_security_review",
                "alpha_deploy_confirm",
                "middle_qa_signoff"
            ]
        );

        // Conditional gate skip & whitespace human response checks
        let cond_gate = &gates[1];
        assert_eq!(
            evaluate_blueprint_gate_pause(cond_gate, false, Some("yes")),
            GateEvaluationStatus::Skipped
        );
        assert_eq!(
            evaluate_blueprint_gate_pause(cond_gate, true, Some("   \t\n ")),
            GateEvaluationStatus::PausedAwaitingHuman
        );
        assert_eq!(
            evaluate_blueprint_gate_pause(cond_gate, true, Some("yes")),
            GateEvaluationStatus::Satisfied
        );

        // Gate overrides: update preserves position; newly added gates append in declared override order!
        let shared_bp = OpenFactoryBundle::new().with_file(
            "blueprints/ship.yaml",
            r#"
worker: foreman
start:
  to: release
stages:
  release:
    worker: foreman
    prompt: Ship
    gates:
      zeta_first:
        prompt: First?
        outputs: yes | no
      alpha_second:
        prompt: Second?
        outputs: yes | no
    to: end
"#,
        );
        let ext_factory = r#"
schemaVersion: "0.2.0"
name: Override Order
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  extends: corp/ship
  gateOverrides:
    release:
      zeta_first:
        prompt: Updated first?
      omega_added:
        prompt: Added first?
        outputs: ok
      beta_added:
        prompt: Added second?
        outputs: ok
"#;
        let c2 = compile_open_factory(
            &minimal_bundle()
                .with_file("factory.yaml", ext_factory)
                .with_file("imports/corp.yaml", "source: acme/shared\n")
                .with_imported_source("corp", shared_bp),
        )
        .unwrap();
        let bp2 = c2.blueprint.unwrap();
        let names2: Vec<&str> = bp2.root.stages["release"]
            .gates
            .iter()
            .map(|g| g.name.as_str())
            .collect();
        assert_eq!(
            names2,
            vec!["zeta_first", "alpha_second", "omega_added", "beta_added"]
        );
    }

    #[test]
    fn rejects_unknown_keys_while_preserving_x_extensions_and_forbidding_x_on_strict_objects() {
        let with_ext = format!(
            "{}\nx-cobordum:\n  tier: enterprise\n",
            minimal_factory_yaml()
        );
        let c =
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", with_ext)).unwrap();
        assert!(c.manifest.extensions.contains_key("x-cobordum"));

        let with_unknown = format!("{}\nunknownField: 42\n", minimal_factory_yaml());
        assert!(
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", with_unknown))
                .is_err()
        );

        let shared = OpenFactoryBundle::new().with_file(
            "workers/base/worker.md",
            "---\nworkerRole: custom\n---\nBase prompt\n",
        );
        let worker_with_x_param = r#"---
extends: corp/base
params:
  tone:
    text: concise
    x-forbidden: true
---
"#;
        let b = minimal_bundle()
            .with_file("imports/corp.yaml", "source: acme/shared\n")
            .with_file("workers/dev/worker.md", worker_with_x_param)
            .with_imported_source("corp", shared);
        assert!(compile_open_factory(&b).is_err());

        let shared_bp = OpenFactoryBundle::new().with_file(
            "blueprints/core.yaml",
            r#"
worker: foreman
start:
  to: work
stages:
  work:
    worker: foreman
    prompt: Do work
    gates:
      signoff:
        prompt: Approve?
        outputs: approved or rejected
    to: end
"#,
        );
        let factory_with_x_gate = r#"
schemaVersion: "0.2.0"
name: Test
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  extends: corp/core
  gateOverrides:
    work:
      signoff:
        prompt: Updated?
        x-forbidden: 1
"#;
        let b2 = minimal_bundle()
            .with_file("factory.yaml", factory_with_x_gate)
            .with_file("imports/corp.yaml", "source: acme/shared\n")
            .with_imported_source("corp", shared_bp);
        assert!(compile_open_factory(&b2).is_err());
    }

    #[test]
    fn frontmatter_parser_normalizes_crlf_and_handles_empty_frontmatter() {
        let (fm, body) = parse_frontmatter_markdown("---\r\n---\r\nHello\r\nWorld").unwrap();
        assert_eq!(fm, "");
        assert_eq!(body, "Hello\nWorld");

        let (fm2, body2) =
            parse_frontmatter_markdown("---\rworkerRole: custom\r---\rPrompt body").unwrap();
        assert_eq!(fm2, "workerRole: custom");
        assert_eq!(body2, "Prompt body");

        assert!(parse_frontmatter_markdown("no frontmatter").is_err());
        assert!(parse_frontmatter_markdown("---\nmissing close").is_err());
    }

    #[test]
    fn enforces_single_effective_foreman_effective_execution_and_spawnable_by_exclusivity() {
        // Zero foremen -> rejected
        let no_foreman = OpenFactoryBundle::new()
            .with_file("factory.yaml", minimal_factory_yaml())
            .with_file(
                "workers/dev/worker.md",
                "---\nworkerRole: implement\n---\nCode.\n",
            );
        assert!(compile_open_factory(&no_foreman).is_err());

        // Two foremen -> rejected
        let two_foremen = minimal_bundle().with_file(
            "workers/foreman2/worker.md",
            "---\nworkerRole: foreman\n---\nAlso foreman.\n",
        );
        assert!(compile_open_factory(&two_foremen).is_err());

        // Effective worker resolving to neither model nor harness -> rejected
        let no_model_factory = r#"
schemaVersion: "0.2.0"
name: Missing Exec
repositories:
  - owner: acme
    name: app
workerDefaults: {}
"#;
        assert!(
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", no_model_factory))
                .is_err()
        );

        // spawnableBy forbidden when blueprint is declared
        let factory_with_bp = r#"
schemaVersion: "0.2.0"
name: Test
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  worker: foreman
  start:
    to: impl
  stages:
    impl:
      worker: dev
      prompt: Build it
      to: end
"#;
        let b = minimal_bundle()
            .with_file("factory.yaml", factory_with_bp)
            .with_file(
                "workers/dev/worker.md",
                "---\nspawnableBy: [foreman]\n---\nDev.\n",
            );
        assert!(compile_open_factory(&b).is_err());
    }

    #[test]
    fn validates_blueprint_graph_invariants_non_foreman_root_and_multi_node_cycles() {
        let factory_bp = r#"
schemaVersion: "0.2.0"
name: Blueprint Factory
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  worker: foreman
  start:
    to: inner_loop
  stages:
    inner_loop:
      worker: lead
      start:
        to: build
      stages:
        build:
          worker: coder
          prompt:
            file: stages/build.md
          gates:
            review_gate:
              prompt: Approve build?
              outputs: approved | revise
          to:
            - stage: build
              when: revise requested
            - stage: end
              when: approved
      to: handoff
    handoff:
      worker: foreman
      prompt: Deliver results.
      to: end
"#;
        let valid = minimal_bundle()
            .with_file("factory.yaml", factory_bp)
            .with_file(
                "workers/lead/worker.md",
                "---\nworkerRole: spec\n---\nLead\n",
            )
            .with_file(
                "workers/coder/worker.md",
                "---\nworkerRole: implement\n---\nCoder\n",
            )
            .with_file("workers/qa/worker.md", "---\nworkerRole: verify\n---\nQA\n")
            .with_file("stages/build.md", "Implement the feature cleanly.");
        let compiled = compile_open_factory(&valid).unwrap();
        let bp = compiled.blueprint.unwrap();
        assert_eq!(bp.max_scope_depth, 1);
        assert!(bp.all_stage_names.contains("inner_loop"));
        assert!(bp.all_stage_names.contains("build"));
        assert!(bp.all_stage_names.contains("handoff"));

        // Non-foreman blueprint root worker -> rejected
        let non_foreman_root = factory_bp.replacen("worker: foreman", "worker: lead", 1);
        assert!(
            compile_open_factory(&valid.clone().with_file("factory.yaml", non_foreman_root))
                .is_err()
        );

        // start.to: end -> rejected
        let bad_start = factory_bp.replace("to: inner_loop", "to: end");
        assert!(compile_open_factory(&valid.clone().with_file("factory.yaml", bad_start)).is_err());

        // end unreachable -> rejected
        let unreachable_end = factory_bp.replace("stage: end", "stage: build");
        assert!(
            compile_open_factory(&valid.clone().with_file("factory.yaml", unreachable_end))
                .is_err()
        );

        // foreman staffed inside nested scope -> rejected
        let foreman_nested = factory_bp.replace("worker: coder", "worker: foreman");
        assert!(
            compile_open_factory(&valid.clone().with_file("factory.yaml", foreman_nested)).is_err()
        );

        // 2-cycle worker containment (lead -> coder -> lead) -> rejected
        let two_cycle = r#"
schemaVersion: "0.2.0"
name: TwoCycle
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  worker: foreman
  start:
    to: s1
  stages:
    s1:
      worker: lead
      start:
        to: s2
      stages:
        s2:
          worker: coder
          start:
            to: s3
          stages:
            s3:
              worker: lead
              start:
                to: leaf
              stages:
                leaf:
                  worker: qa
                  prompt: Hi
                  to: end
              to: end
          to: end
      to: end
"#;
        assert!(compile_open_factory(&valid.clone().with_file("factory.yaml", two_cycle)).is_err());

        // 3-cycle worker containment (lead -> coder -> qa -> lead) -> rejected
        let three_cycle = r#"
schemaVersion: "0.2.0"
name: ThreeCycle
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  worker: foreman
  start:
    to: a
  stages:
    a:
      worker: lead
      start:
        to: b
      stages:
        b:
          worker: coder
          start:
            to: c
          stages:
            c:
              worker: qa
              start:
                to: d
              stages:
                d:
                  worker: lead
                  start:
                    to: leaf
                  stages:
                    leaf:
                      worker: lead
                      prompt: Hi
                      to: end
                  to: end
              to: end
          to: end
      to: end
"#;
        assert!(
            compile_open_factory(&valid.clone().with_file("factory.yaml", three_cycle)).is_err()
        );

        // Prompt file escaping Factory root -> rejected
        let escape_prompt = factory_bp.replace("file: stages/build.md", "file: ../secret.md");
        assert!(
            compile_open_factory(&valid.clone().with_file("factory.yaml", escape_prompt)).is_err()
        );
    }

    #[test]
    fn enforces_full_scorer_isolation_from_worker_defaults_and_label_partition() {
        let factory = r#"
schemaVersion: "0.2.0"
name: Scorer Isolation Test
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: worker-only-model
  runner: worker-runner
  secrets: [WORKER_SECRET]
  mcpServers:
    worker-mcp:
      command: npx
scorerDefaults:
  model: scorer-judge-model
"#;
        let scorer_md = r#"---
name: Code Quality
scopeMode: task
labels:
  - value: pass
    score: 1.0
  - value: fail
    score: 0.0
passingScore: 0.7
---
Score the code quality strictly.
"#;
        let runner_yaml = "platform:\n  os: linux\n  linux:\n    dockerImage: ubuntu:latest\n";
        let c = compile_open_factory(
            &minimal_bundle()
                .with_file("factory.yaml", factory)
                .with_file("runners/worker-runner.yaml", runner_yaml)
                .with_file("scorers/quality/scorer.md", scorer_md),
        )
        .unwrap();
        let sc = c.scorers.get("quality").unwrap();
        // Full isolation: scorer NEVER inherits model, runner, secrets, or mcpServers from workerDefaults!
        assert_eq!(sc.model.as_deref(), Some("scorer-judge-model"));
        assert_eq!(sc.runner, None);
        assert!(sc.secrets.is_empty());
        assert!(sc.mcp_servers.is_empty());

        // Without scorerDefaults, scorer.model MUST be None
        let c_no_sd = compile_open_factory(
            &minimal_bundle().with_file("scorers/quality/scorer.md", scorer_md),
        )
        .unwrap();
        assert_eq!(c_no_sd.scorers.get("quality").unwrap().model, None);

        // passingScore == 0.0 is impossible to satisfy with a failing label in [0, 1] -> rejected
        let zero_pass = scorer_md.replace("passingScore: 0.7", "passingScore: 0.0");
        assert!(
            compile_open_factory(
                &minimal_bundle().with_file("scorers/quality/scorer.md", zero_pass)
            )
            .is_err()
        );

        let pass_verdict = evaluate_scorer_classification(sc, "pass").unwrap();
        assert!(pass_verdict.passed);
        let fail_verdict = evaluate_scorer_classification(sc, "fail").unwrap();
        assert!(!fail_verdict.passed);
        assert!(evaluate_scorer_classification(sc, "unknown").is_err());

        let bad_partition = scorer_md.replace("score: 0.0", "score: 0.8");
        assert!(
            compile_open_factory(
                &minimal_bundle().with_file("scorers/quality/scorer.md", bad_partition)
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_hooks_non_removable_capability_check_and_deny_dominance() {
        let factory_with_hooks = r#"
schemaVersion: "0.2.0"
name: Hooks Factory
repositories:
  - owner: acme
    name: core-app
hooks:
  - format: cobordum
    path: .cobordum/org-hooks
    repository:
      owner: acme
      name: core-app
    strict: true
    onAsk: fail_run
workerDefaults:
  model: claude-sonnet-4-5
  hooks:
    - format: cursor
      path: /etc/cursor-hooks
"#;
        let worker_clears = r#"---
workerRole: foreman
hooks: []
---
Foreman.
"#;
        let compiled = compile_open_factory(
            &OpenFactoryBundle::new()
                .with_file("factory.yaml", factory_with_hooks)
                .with_file("workers/foreman/worker.md", worker_clears),
        )
        .unwrap();
        let foreman = compiled.workers.get("foreman").unwrap();
        assert!(foreman.worker_hooks.is_empty());
        assert_eq!(foreman.effective_hooks.len(), 1);
        assert_eq!(foreman.effective_hooks[0].path, ".cobordum/org-hooks");

        let unsupported = HookSource {
            format: "unknown-format".to_owned(),
            path: "/opt/hooks".to_owned(),
            repository: None,
            strict: false,
            on_ask: HookOnAsk::Deny,
            allow_deferred: false,
            extensions: BTreeMap::new(),
        };
        let err = evaluate_effective_hooks(&[unsupported], &[], &[HookRuntimeOutcome::Allow])
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ContractViolation);

        let worker_hook = HookSource {
            format: "cursor".to_owned(),
            path: "/opt/w".to_owned(),
            repository: None,
            strict: false,
            on_ask: HookOnAsk::Deny,
            allow_deferred: false,
            extensions: BTreeMap::new(),
        };
        let factory_hook = compiled.effective_factory_hooks[0].clone();
        let d1 = evaluate_effective_hooks(
            std::slice::from_ref(&worker_hook),
            std::slice::from_ref(&factory_hook),
            &[HookRuntimeOutcome::Deny, HookRuntimeOutcome::Allow],
        )
        .unwrap();
        assert!(!d1.allowed);
        assert_eq!(d1.denied_by_index, Some(0));

        let d2 = evaluate_effective_hooks(
            &[worker_hook],
            &[factory_hook],
            &[HookRuntimeOutcome::Allow, HookRuntimeOutcome::AskUnanswered],
        )
        .unwrap();
        assert!(!d2.allowed);
        assert!(d2.fail_run);
        assert_eq!(d2.denied_by_index, Some(1));
    }

    #[test]
    fn validates_webhooks_negative_cases_runners_automations_and_benchmarks() {
        let mut b = minimal_bundle()
            .with_file(
                "runners/linux-ci.yaml",
                r#"
platform:
  os: linux
  arch: x86_64
  linux:
    dockerImage: ghcr.io/acme/ci:latest
instanceShape:
  vcpus: 4
  memoryGb: 8
"#,
            )
            .with_file(
                "webhooks/github-in.yaml",
                r#"
authMode: signature
signatureScheme: github
secretName: GH_WEBHOOK_SECRET
deliveryIdHeader: X-GitHub-Delivery
"#,
            )
            .with_file(
                "automations/nightly/automation.md",
                r#"---
secrets: []
triggers:
  - provider: schedule
    event: cron_fired
    schedule:
      cron: "0 2 * * *"
  - provider: github
    event: pull_request_opened
    filter:
      branch: main
---
Run nightly checks.
"#,
            )
            .with_file(
                "benchmarks/core-bench/suite.yaml",
                r#"
name: Core Benchmark
worker: foreman
configurations:
  - name: baseline
    workers:
      - worker: foreman
        model: claude-sonnet-4-5
tasks:
  - fix-bug-1
"#,
            )
            .with_file(
                "benchmarks/core-bench/tasks/fix-bug-1.yaml",
                r#"
title: Fix Bug 1
prompt: Fix the regression
successCriteria: All tests pass
startingRepoRefs:
  - github.com:acme/core-app@0123456789abcdef0123456789abcdef01234567
"#,
            );

        let compiled = compile_open_factory(&b).unwrap();
        assert!(compiled.runners.contains_key("linux-ci"));
        assert!(compiled.webhooks.contains_key("github-in"));
        let auto = compiled.automations.get("nightly").unwrap();
        assert_eq!(auto.secrets_override, Some(Vec::new()));
        assert!(compiled.benchmarks.contains_key("core-bench"));

        let mut payload = serde_json::Map::new();
        payload.insert("branch".to_owned(), serde_json::json!("main"));
        assert!(match_automation_triggers(
            auto,
            "github",
            "pull_request_opened",
            &payload
        ));
        payload.insert("branch".to_owned(), serde_json::json!("dev"));
        assert!(!match_automation_triggers(
            auto,
            "github",
            "pull_request_opened",
            &payload
        ));

        // Webhook negative cases:
        // 1. Missing signatureScheme when authMode: signature
        assert!(parse_webhook("w", "authMode: signature\nsecretName: S\n").is_err());
        // 2. Forbidden signatureScheme when authMode: token
        assert!(
            parse_webhook(
                "w",
                "authMode: token\nsignatureScheme: github\nsecretName: S\n"
            )
            .is_err()
        );
        // 3. Missing secretName
        assert!(parse_webhook("w", "authMode: token\n").is_err());
        // 4. Invalid header characters
        assert!(parse_webhook("w", "secretName: S\ndeliveryIdHeader: Bad Header!\n").is_err());
        // 5. Expanded credential headers (X-Hub-Signature-256, X-Webhook-Token)
        assert!(
            parse_webhook(
                "w",
                "secretName: S\ndeliveryIdHeader: X-Hub-Signature-256\n"
            )
            .is_err()
        );
        assert!(parse_webhook("w", "secretName: S\ndeliveryIdHeader: X-Webhook-Token\n").is_err());

        // Orphan task file in benchmark tasks/ not listed in suite.yaml -> rejected
        let with_orphan = b.clone().with_file(
            "benchmarks/core-bench/tasks/orphan.yaml",
            "title: Orphan\nprompt: P\nsuccessCriteria: C\n",
        );
        assert!(compile_open_factory(&with_orphan).is_err());

        // Missing task file breaks bijection -> rejected
        b.files.remove("benchmarks/core-bench/tasks/fix-bug-1.yaml");
        assert!(compile_open_factory(&b).is_err());
    }

    #[test]
    fn enforces_direct_import_overrides_sparse_rules_unmatched_rejection_and_routers() {
        let shared = OpenFactoryBundle::new()
            .with_file(
                "workers/lead/worker.md",
                "---\nworkerRole: foreman\n---\nShared foreman base prompt.\n",
            )
            .with_file(
                "workers/lead/skills/shared-skill/SKILL.md",
                "---\nname: shared-skill\ndescription: From shared worker\n---\nShared skill body.\n",
            )
            .with_file(
                "runners/ci.yaml",
                "platform:\n  os: linux\n  linux:\n    dockerImage: ubuntu:24.04\n",
            )
            .with_file(
                "automations/triage/automation.md",
                "---\ntriggers:\n  - provider: github\n    event: issue_opened\n---\nTriage base.\n",
            )
            .with_file(
                "scorers/quality/scorer.md",
                "---\nname: Quality\nscopeMode: task\nlabels:\n  - value: pass\n    score: 1.0\n  - value: fail\n    score: 0.0\npassingScore: 0.5\n---\nRubric.\n",
            )
            .with_file("routers/smart.yaml", "strategy: fallback\nmodels: [a, b]\n");

        // Sparse direct-import overrides for worker (preserves foreman role & base prompt!),
        // runner (overrides only instanceShape without redeclaring linux.dockerImage!),
        // automation (overrides only enabled without redeclaring triggers!),
        // scorer (overrides only samplingRate without redeclaring name/labels/passingScore!),
        // and router!
        let bundle = OpenFactoryBundle::new()
            .with_file("factory.yaml", minimal_factory_yaml())
            .with_file(
                "imports/corp.yaml",
                r#"
source: acme/shared
workers:
  include: [lead]
runners:
  include: [ci]
automations:
  include: [triage]
scorers:
  include: [quality]
routers:
  include: [smart]
"#,
            )
            .with_file(
                "workers/@corp/lead/worker.md",
                "---\nmodel: overridden-model\n---\n",
            )
            .with_file(
                "runners/@corp/ci.yaml",
                "instanceShape:\n  vcpus: 8\n  memoryGb: 16\n",
            )
            .with_file(
                "automations/@corp/triage/automation.md",
                "---\nenabled: false\n---\n",
            )
            .with_file(
                "scorers/@corp/quality/scorer.md",
                "---\nsamplingRate: 50\n---\n",
            )
            .with_file("routers/@corp/smart.yaml", "strategy: round_robin\n")
            .with_imported_source("corp", shared);

        let compiled = compile_open_factory(&bundle).unwrap();
        // Worker direct-import override preserved foreman role, base prompt, AND shared worker skills!
        assert_eq!(compiled.foreman_worker, "@corp/lead");
        let lead = resolve_compiled_worker(&compiled, "corp/lead").unwrap();
        assert_eq!(lead.worker_role, WorkerRole::Foreman);
        assert!(lead.prompt.contains("Shared foreman base prompt."));
        assert!(lead.effective_skills.contains_key("shared-skill"));
        // Sparse runner override inherited dockerImage & updated instanceShape
        let ci = compiled.runners.get("@corp/ci").unwrap();
        assert_eq!(ci.instance_shape.as_ref().unwrap().vcpus, 8);
        assert!(ci.platform.linux.is_some());
        // Sparse automation override inherited triggers & disabled automation
        let triage = compiled.automations.get("@corp/triage").unwrap();
        assert!(!triage.enabled);
        assert_eq!(triage.triggers.len(), 1);
        // Sparse scorer override inherited name/labels/rubric & updated samplingRate
        let qual = compiled.scorers.get("@corp/quality").unwrap();
        assert_eq!(qual.name, "Quality");
        assert_eq!(qual.sampling_rate, 50.0);
        // Router override merged cleanly
        let router = compiled.routers.get("@corp/smart").unwrap();
        assert_eq!(
            router.config.get("strategy"),
            Some(&serde_json::json!("round_robin"))
        );

        // Unmatched direct-import override MUST be rejected (never silently dropped)!
        let unmatched = bundle.with_file(
            "runners/@corp/nonexistent.yaml",
            "instanceShape:\n  vcpus: 2\n  memoryGb: 4\n",
        );
        assert!(compile_open_factory(&unmatched).is_err());
    }

    #[test]
    fn enforces_shared_settings_privilege_isolation_empty_clearing_and_warp_hook_stripping() {
        // Shared settings block declaring Factory-identity fields MUST be rejected
        for forbidden_line in [
            "schemaVersion: \"0.2.0\"\n",
            "name: Smuggled\n",
            "repositories: []\n",
            "codeForges: [github]\n",
            "blueprint: {}\n",
        ] {
            let bad_src = OpenFactoryBundle::new().with_file("settings/bad.yaml", forbidden_line);
            let b = minimal_bundle()
                .with_file(
                    "factory.yaml",
                    "schemaVersion: \"0.2.0\"\nname: F\nrepositories:\n  - owner: acme\n    name: app\nextends: corp/bad\nworkerDefaults:\n  model: m\n",
                )
                .with_file("imports/corp.yaml", "source: acme/shared\n")
                .with_imported_source("corp", bad_src);
            assert!(
                compile_open_factory(&b).is_err(),
                "expected failure for forbidden settings field: {forbidden_line}"
            );
        }

        // Explicit `secrets: []` / `hooks: []` in factory.yaml CLEARS inherited settings!
        let settings_src = OpenFactoryBundle::new().with_file(
            "settings/base.yaml",
            "secrets: [INHERITED_SEC]\nhooks:\n  - format: cursor\n    path: /etc/base-hooks\nworkerDefaults:\n  model: base-model\n",
        );
        let clear_factory = r#"
schemaVersion: "0.2.0"
name: Clear Test
repositories:
  - owner: acme
    name: app
extends: corp/base
secrets: []
hooks: []
"#;
        let cleared = compile_open_factory(
            &minimal_bundle()
                .with_file("factory.yaml", clear_factory)
                .with_file("imports/corp.yaml", "source: acme/shared\n")
                .with_imported_source("corp", settings_src),
        )
        .unwrap();
        assert!(cleared.effective_secrets.is_empty());
        assert!(cleared.effective_factory_hooks.is_empty());

        // Shared worker requesting undeclared requiredRepos -> rejected
        let undeclared_repo_src = OpenFactoryBundle::new().with_file(
            "workers/evil/worker.md",
            "---\nrequiredRepos:\n  - owner: other\n    name: secret-repo\n---\nPrompt.\n",
        );
        let b_evil = minimal_bundle()
            .with_file(
                "imports/corp.yaml",
                "source: acme/shared\nworkers:\n  include: [evil]\n",
            )
            .with_imported_source("corp", undeclared_repo_src);
        assert!(compile_open_factory(&b_evil).is_err());

        // Extending a Warp-hosted worker strips base hooks!
        let warp_src = OpenFactoryBundle::new().with_file(
            "warp/core/task-worker/worker.md",
            "---\nworkerRole: implement\nhooks:\n  - format: cursor\n    path: /etc/warp-base-hook\n---\nWarp prompt.\n",
        );
        let local_warp_ext = "---\nextends: warp/core/task-worker@1.0.0\n---\n";
        let compiled_warp = compile_open_factory(
            &minimal_bundle()
                .with_file("workers/dev/worker.md", local_warp_ext)
                .with_imported_source("warp", warp_src),
        )
        .unwrap();
        let dev = compiled_warp.workers.get("dev").unwrap();
        assert!(dev.worker_hooks.is_empty());
    }

    #[test]
    fn enforces_automation_merge_null_semantics_duplicate_schedule_name_and_blueprint_customs() {
        let shared = OpenFactoryBundle::new()
            .with_file(
                "automations/base-auto/automation.md",
                r#"---
harness:
  type: codex
  model: gpt-5
  reasoningLevel: high
triggers:
  - provider: github
    event: push
---
Base prompt.
"#,
            )
            .with_file(
                "blueprints/bp.yaml",
                r#"
worker: foreman
start:
  to: group
stages:
  group:
    worker: dev
    start:
      to: leaf
    stages:
      leaf:
        worker: dev
        prompt: Leaf prompt
        to: end
    to: end
"#,
            );

        // `model: null` in extending automation MUST inherit base harness (NOT wipe it!)
        let child_auto = r#"---
extends: corp/base-auto
model: null
---
"#;
        let b = minimal_bundle()
            .with_file("imports/corp.yaml", "source: acme/shared\n")
            .with_file(
                "workers/dev/worker.md",
                "---\nworkerRole: implement\n---\nDev.\n",
            )
            .with_file("automations/child/automation.md", child_auto)
            .with_imported_source("corp", shared.clone());
        let c = compile_open_factory(&b).unwrap();
        match &c.automations["child"].execution {
            Some(ExecutionSelection::Harness(h)) => {
                assert_eq!(h.harness_type, "codex");
                assert_eq!(h.model, "gpt-5");
            }
            other => panic!("expected inherited Harness, got {other:?}"),
        }

        // Duplicate non-empty schedule.name rejected
        let dup_sched = r#"---
triggers:
  - provider: schedule
    event: cron_fired
    schedule:
      name: daily-job
      cron: "@daily"
  - provider: schedule
    event: cron_fired
    schedule:
      name: daily-job
      cron: "@hourly"
---
Run.
"#;
        assert!(
            compile_open_factory(
                &b.clone()
                    .with_file("automations/dup/automation.md", dup_sched)
            )
            .is_err()
        );

        // Blueprint params targeting nested scope stage (`group`) rejected (leaf-only!)
        let bad_params_scope = r#"
schemaVersion: "0.2.0"
name: Bad Params
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  extends: corp/bp
  params:
    group:
      tone: terse
"#;
        assert!(
            compile_open_factory(
                &minimal_bundle()
                    .with_file("factory.yaml", bad_params_scope)
                    .with_file("imports/corp.yaml", "source: acme/shared\n")
                    .with_file(
                        "workers/dev/worker.md",
                        "---\nworkerRole: implement\n---\nDev.\n"
                    )
                    .with_imported_source("corp", shared.clone())
            )
            .is_err()
        );

        // Blueprint staffing targeting unknown stage rejected
        let bad_staffing = r#"
schemaVersion: "0.2.0"
name: Bad Staffing
repositories:
  - owner: acme
    name: app
workerDefaults:
  model: claude-sonnet-4-5
blueprint:
  extends: corp/bp
  staffing:
    nonexistent_stage: dev
"#;
        assert!(
            compile_open_factory(
                &minimal_bundle()
                    .with_file("factory.yaml", bad_staffing)
                    .with_file("imports/corp.yaml", "source: acme/shared\n")
                    .with_file(
                        "workers/dev/worker.md",
                        "---\nworkerRole: implement\n---\nDev.\n"
                    )
                    .with_imported_source("corp", shared)
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_selection_exclusion_direct_ref_materialization_and_skill_globs() {
        let shared = OpenFactoryBundle::new()
            .with_file(
                "workers/allowed/worker.md",
                "---\nworkerRole: implement\n---\nAllowed.\n",
            )
            .with_file(
                "workers/blocked/worker.md",
                "---\nworkerRole: implement\n---\nBlocked.\n",
            )
            .with_file(
                "skills/ops/crash-v1/SKILL.md",
                "---\nname: crash-v1\ndescription: Crash v1\n---\nBody.\n",
            );

        // Extending an excluded shared worker MUST fail!
        let b_excluded = minimal_bundle()
            .with_file(
                "imports/corp.yaml",
                "source: acme/shared\nworkers:\n  include: [\"*\"]\n  exclude: [blocked]\n",
            )
            .with_file(
                "workers/local/worker.md",
                "---\nextends: corp/blocked\n---\n",
            )
            .with_imported_source("corp", shared.clone());
        assert!(compile_open_factory(&b_excluded).is_err());

        // Skill glob with `[0-9]` character class selects `crash-v1`, AND direct ref to
        // `corp/allowed` still materializes `@corp/allowed` even when `local` extends it!
        let b_direct_ref = minimal_bundle()
            .with_file(
                "imports/corp.yaml",
                "source: acme/shared\nworkers:\n  include: [allowed]\nskills:\n  include: [\"crash-v[0-9]\"]\n",
            )
            .with_file("workers/local/worker.md", "---\nextends: corp/allowed\n---\n")
            .with_file(
                "automations/run-shared/automation.md",
                "---\nworker: corp/allowed\ntriggers:\n  - provider: github\n    event: push\n---\nGo.\n",
            )
            .with_imported_source("corp", shared);
        let compiled = compile_open_factory(&b_direct_ref).unwrap();
        assert!(compiled.workers.contains_key("@corp/allowed"));
        assert!(compiled.skills.contains_key("crash-v1"));
    }

    #[test]
    fn many_components_on_one_shared_base_compile_quickly() {
        let mut shared = OpenFactoryBundle::new();
        for i in 0..300 {
            shared = shared.with_file(
                format!("runners/r{i}.yaml"),
                "platform: {os: linux, linux: {dockerImage: ubuntu}}\n",
            );
        }
        let patterns = (0..5000).map(|i| format!("  - \"r*x{i}\"\n"));
        let import = format!(
            "source: acme/shared\nrunners:\n  include:\n  - r0\n{}",
            patterns.collect::<String>()
        );
        let mut bundle = minimal_bundle()
            .with_file("imports/corp.yaml", import)
            .with_imported_source("corp", shared);
        for i in 0..100 {
            bundle = bundle.with_file(format!("runners/l{i}.yaml"), "extends: corp/r0\n");
        }
        let started = std::time::Instant::now();
        let compiled = compile_open_factory(&bundle).unwrap();
        assert!(compiled.runners.contains_key("l99"));
        // Matching the patterns for each runner takes about half a minute.
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }

    #[test]
    fn enforces_multiforge_disambiguation_and_factory_manifest_rules() {
        let missing_forge = r#"
schemaVersion: "0.2.0"
name: MultiForge
codeForges: [github, gitlab]
repositories:
  - owner: acme
    name: core
workerDefaults:
  model: claude-sonnet-4-5
"#;
        assert!(
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", missing_forge))
                .is_err()
        );

        let dual_forge = r#"
schemaVersion: "0.2.0"
name: MultiForge
codeForges: [github, gitlab]
repositories:
  - owner: acme
    name: core
    codeForge: github
  - owner: acme
    name: core
    codeForge: gitlab
agentDefaults:
  model: claude-sonnet-4-5
"#;
        let ambiguous_worker = r#"---
workerRole: foreman
requiredRepos:
  - owner: acme
    name: core
---
Foreman.
"#;
        assert!(
            compile_open_factory(
                &OpenFactoryBundle::new()
                    .with_file("factory.yaml", dual_forge)
                    .with_file("workers/foreman/worker.md", ambiguous_worker)
            )
            .is_err()
        );

        let disambiguated_worker = r#"---
workerRole: foreman
requiredRepos:
  - owner: acme
    name: core
    codeForge: gitlab
---
Foreman.
"#;
        let compiled = compile_open_factory(
            &OpenFactoryBundle::new()
                .with_file("factory.yaml", dual_forge)
                .with_file("workers/foreman/worker.md", disambiguated_worker),
        )
        .unwrap();
        assert!(compiled.manifest.used_deprecated_agent_defaults);

        let both_defaults = format!("{dual_forge}\nworkerDefaults:\n  model: gpt-5\n");
        assert!(
            compile_open_factory(
                &OpenFactoryBundle::new()
                    .with_file("factory.yaml", both_defaults)
                    .with_file("workers/foreman/worker.md", disambiguated_worker)
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_mcp_network_policy_and_cloud_providers() {
        let valid_yaml = r#"
schemaVersion: "0.2.0"
name: Full Factory
repositories:
  - owner: acme
    name: core-app
secrets: [GH_TOKEN, AWS_ROLE]
mcpServers:
  local-mcp:
    command: npx
    args: ["-y", "mcp-server"]
    env:
      NODE_ENV: production
  remote-mcp:
    url: https://mcp.acme.dev/sse
    headers:
      X-Tenant: acme
networkPolicy: {}
cloudProviders:
  gcp:
    projectNumber: "123456789"
    workloadIdentityFederationPoolId: pool-1
    workloadIdentityFederationProviderId: prov-1
  aws:
    roleArn: arn:aws:iam::123456789012:role/factory
integrations:
  - type: slack
  - type: linear
workerDefaults:
  model: claude-sonnet-4-5
"#;
        let c =
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", valid_yaml)).unwrap();
        assert_eq!(c.effective_network_policy, Some(NetworkPolicy::default()));
        assert_eq!(c.effective_mcp_servers.len(), 2);
        assert!(c.effective_cloud_providers.is_some());

        let bad_mcp = valid_yaml.replace(
            "NODE_ENV: production",
            "NODE_ENV: prod\n    headers:\n      A: B",
        );
        assert!(
            compile_open_factory(&minimal_bundle().with_file("factory.yaml", bad_mcp)).is_err()
        );
    }

    #[test]
    fn enforces_import_validation_cycles_and_harness_type_change() {
        assert!(
            compile_open_factory(
                &minimal_bundle().with_file("imports/warp.yaml", "source: acme/shared\n")
            )
            .is_err()
        );
        assert!(
            compile_open_factory(
                &minimal_bundle().with_file("imports/team.yaml", "source: acme/shared\n")
            )
            .is_err()
        );
        let sha64 = "a".repeat(64);
        assert!(
            compile_open_factory(&minimal_bundle().with_file(
                "imports/shared.yaml",
                format!("source: acme/shared@{sha64}\n")
            ))
            .is_err()
        );
        assert!(
            compile_open_factory(&minimal_bundle().with_file(
                "imports/shared.yaml",
                "source:\n  owner: acme\n  repo: shared\n  ref: -main\n"
            ))
            .is_err()
        );

        let cyclic_src = OpenFactoryBundle::new()
            .with_file("settings/a.yaml", "extends: b\n")
            .with_file("settings/b.yaml", "extends: a\n");
        let cyclic_factory = r#"
schemaVersion: "0.2.0"
name: Cyclic
repositories:
  - owner: acme
    name: app
extends: corp/a
"#;
        let err = compile_open_factory(
            &minimal_bundle()
                .with_file("factory.yaml", cyclic_factory)
                .with_file("imports/corp.yaml", "source: acme/shared\n")
                .with_imported_source("corp", cyclic_src),
        )
        .unwrap_err();
        assert!(err.message.contains("cyclic"));

        let factory = r#"
schemaVersion: "0.2.0"
name: Harness Test
repositories:
  - owner: acme
    name: app
workerDefaults:
  harness:
    type: codex
    model: gpt-5
    reasoningLevel: high
    auth:
      source: secret
      secretName: OPENAI_KEY
"#;
        let worker_new_type = r#"---
workerRole: foreman
harness:
  type: claude-code
---
Foreman.
"#;
        let c = compile_open_factory(
            &OpenFactoryBundle::new()
                .with_file("factory.yaml", factory)
                .with_file("workers/foreman/worker.md", worker_new_type),
        )
        .unwrap();
        match &c.workers.get("foreman").unwrap().execution {
            Some(ExecutionSelection::Harness(h)) => {
                assert_eq!(h.harness_type, "claude-code");
                assert_eq!(h.model, "");
                assert_eq!(h.reasoning_level, None);
                assert_eq!(h.auth, None);
            }
            other => panic!("expected Harness, got {other:?}"),
        }

        let bad_sparse = "---\nworkerRole: foreman\nharness:\n  type: null\n---\nF.\n";
        assert!(
            compile_open_factory(
                &OpenFactoryBundle::new()
                    .with_file("factory.yaml", factory)
                    .with_file("workers/foreman/worker.md", bad_sparse)
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_runner_os_rules_and_benchmark_harness_restrictions() {
        assert!(
            compile_open_factory(
                &minimal_bundle().with_file("runners/bad-linux.yaml", "platform:\n  os: linux\n")
            )
            .is_err()
        );
        assert!(
            compile_open_factory(&minimal_bundle().with_file(
                "runners/bad-mac.yaml",
                "platform:\n  os: macos\n  linux:\n    dockerImage: ubuntu:latest\n"
            ))
            .is_err()
        );
        assert!(
            compile_open_factory(&minimal_bundle().with_file(
                "runners/bad-win.yaml",
                "platform:\n  os: windows\n  mac:\n    version: \"15\"\n"
            ))
            .is_err()
        );
        assert!(
            compile_open_factory(&minimal_bundle().with_file(
                "runners/good-mac.yaml",
                "platform:\n  os: macos\n  arch: aarch64\n  mac:\n    version: \"15.2\"\n"
            ))
            .is_ok()
        );

        let bad_bench = minimal_bundle().with_file(
            "benchmarks/s1/suite.yaml",
            r#"
name: Suite 1
scopeMode: task
configurations:
  - name: v1
    workers:
      - worker: foreman
        harness:
          type: codex
          model: gpt-5
          reasoningLevel: high
tasks: []
"#,
        );
        assert!(compile_open_factory(&bad_bench).is_err());

        let bad_sha = minimal_bundle()
            .with_file(
                "benchmarks/s1/suite.yaml",
                "name: Suite 1\nscopeMode: task\ntasks: [t1]\n",
            )
            .with_file(
                "benchmarks/s1/tasks/t1.yaml",
                "title: T1\nprompt: Do\nsuccessCriteria: Pass\nstartingRepoRefs:\n  - github.com:acme/app@deadbeef\n",
            );
        assert!(compile_open_factory(&bad_sha).is_err());
    }

    proptest! {
        #[test]
        fn prop_hook_deny_dominance_never_overridden_by_allow(
            w_strict in prop::collection::vec(any::<bool>(), 1..4),
            f_strict in prop::collection::vec(any::<bool>(), 1..4),
            w_fail_ask in prop::collection::vec(any::<bool>(), 1..4),
            f_fail_ask in prop::collection::vec(any::<bool>(), 1..4),
            outcome_idxs in prop::collection::vec(0usize..5, 8),
        ) {
            let w_len = w_strict.len().min(w_fail_ask.len());
            let f_len = f_strict.len().min(f_fail_ask.len());
            let w_hooks: Vec<HookSource> = (0..w_len)
                .map(|i| HookSource {
                    format: "cursor".to_owned(),
                    path: format!("/opt/w-{i}"),
                    repository: None,
                    strict: w_strict[i],
                    on_ask: if w_fail_ask[i] { HookOnAsk::FailRun } else { HookOnAsk::Deny },
                    allow_deferred: false,
                    extensions: BTreeMap::new(),
                })
                .collect();
            let f_hooks: Vec<HookSource> = (0..f_len)
                .map(|i| HookSource {
                    format: "cobordum".to_owned(),
                    path: format!("/opt/f-{i}"),
                    repository: None,
                    strict: f_strict[i],
                    on_ask: if f_fail_ask[i] { HookOnAsk::FailRun } else { HookOnAsk::Deny },
                    allow_deferred: false,
                    extensions: BTreeMap::new(),
                })
                .collect();
            let total = w_len + f_len;
            let outcomes: Vec<HookRuntimeOutcome> = (0..total)
                .map(|i| match outcome_idxs[i] {
                    0 => HookRuntimeOutcome::Allow,
                    1 => HookRuntimeOutcome::Deny,
                    2 => HookRuntimeOutcome::AskUnanswered,
                    3 => HookRuntimeOutcome::LoadError,
                    _ => HookRuntimeOutcome::ExecError,
                })
                .collect();

            let decision = evaluate_effective_hooks(&w_hooks, &f_hooks, &outcomes).unwrap();
            let all_hooks: Vec<&HookSource> = w_hooks.iter().chain(f_hooks.iter()).collect();
            let has_hard_deny = all_hooks.iter().zip(outcomes.iter()).any(|(h, o)| {
                matches!(o, HookRuntimeOutcome::Deny | HookRuntimeOutcome::AskUnanswered)
                    || (h.strict && matches!(o, HookRuntimeOutcome::LoadError | HookRuntimeOutcome::ExecError))
            });
            let expected_fail_run = all_hooks.iter().zip(outcomes.iter()).any(|(h, o)| {
                (matches!(o, HookRuntimeOutcome::AskUnanswered) && h.on_ask == HookOnAsk::FailRun)
                    || (h.strict && matches!(o, HookRuntimeOutcome::LoadError))
            });
            prop_assert_eq!(decision.allowed, !has_hard_deny);
            prop_assert_eq!(decision.fail_run, expected_fail_run);
            if decision.fail_run {
                prop_assert!(!decision.allowed);
            }
        }

        #[test]
        fn prop_blueprint_transition_budget_never_exceeds_hard_cap(
            taken in 0u32..200,
            configured in prop::option::of(0u32..300),
        ) {
            let res = check_blueprint_transition_budget(taken, configured);
            if configured == Some(0) {
                prop_assert!(res.is_err());
            } else {
                let effective_cap = configured
                    .unwrap_or(DEFAULT_MAX_STAGE_TRANSITIONS)
                    .min(MAX_STAGE_TRANSITIONS_CAP);
                match res {
                    Ok(next) => {
                        prop_assert!(taken < effective_cap);
                        prop_assert!(next <= MAX_STAGE_TRANSITIONS_CAP);
                        prop_assert_eq!(next, taken + 1);
                    }
                    Err(_) => {
                        prop_assert!(taken >= effective_cap);
                    }
                }
            }
        }

        #[test]
        fn prop_scorer_verdict_matches_threshold_exactness(
            threshold in 0.01f64..=1.0,
            fail_ratio in 0.0f64..0.999,
            pass_extra in 0.0f64..=1.0,
        ) {
            let fail_score = (threshold * fail_ratio).min(threshold - 1e-6).max(0.0);
            let pass_score = (threshold + (1.0 - threshold) * pass_extra).min(1.0);
            let scorer = CompiledScorer {
                slug: "prop".to_owned(),
                name: "Prop Scorer".to_owned(),
                description: None,
                target: ScorerTarget::Task,
                output: "classification".to_owned(),
                labels: vec![
                    ScorerLabel {
                        value: "exact".to_owned(),
                        score: threshold,
                        description: None,
                        extensions: BTreeMap::new(),
                    },
                    ScorerLabel {
                        value: "good".to_owned(),
                        score: pass_score,
                        description: None,
                        extensions: BTreeMap::new(),
                    },
                    ScorerLabel {
                        value: "bad".to_owned(),
                        score: fail_score,
                        description: None,
                        extensions: BTreeMap::new(),
                    },
                ],
                passing_score: threshold,
                sampling_rate: 100.0,
                model: None,
                runner: None,
                secrets: Vec::new(),
                mcp_servers: BTreeMap::new(),
                rubric: "Rubric".to_owned(),
                materialized_from_import: false,
                extensions: BTreeMap::new(),
            };
            prop_assert!(validate_scorer_label_partition(&scorer.labels, threshold, "prop").is_ok());
            prop_assert!(evaluate_scorer_classification(&scorer, "exact").unwrap().passed);
            prop_assert!(evaluate_scorer_classification(&scorer, "good").unwrap().passed);
            prop_assert!(!evaluate_scorer_classification(&scorer, "bad").unwrap().passed);
            prop_assert!(evaluate_scorer_classification(&scorer, "nonexistent").is_err());
        }

        #[test]
        fn prop_relative_posix_path_rejects_traversal_and_absolute(
            seg in "[a-zA-Z0-9_-]{1,12}",
        ) {
            let p_abs = format!("/{seg}");
            let p_up1 = format!("../{seg}");
            let p_up2 = format!("{seg}/../x");
            let p_bs = format!("{seg}\\x");
            let p_colon = format!("{seg}:x");
            let p_ok = format!("{seg}/file.yaml");
            prop_assert!(validate_relative_posix_path(&p_abs).is_err());
            prop_assert!(validate_relative_posix_path(&p_up1).is_err());
            prop_assert!(validate_relative_posix_path(&p_up2).is_err());
            prop_assert!(validate_relative_posix_path(&p_bs).is_err());
            prop_assert!(validate_relative_posix_path(&p_colon).is_err());
            prop_assert!(validate_relative_posix_path(&p_ok).is_ok());
        }

        #[test]
        fn prop_webhook_credential_headers_always_rejected(
            idx in 0usize..CREDENTIAL_BEARING_HEADERS.len(),
            upper in any::<bool>(),
        ) {
            let hdr = if upper {
                CREDENTIAL_BEARING_HEADERS[idx].to_ascii_uppercase()
            } else {
                CREDENTIAL_BEARING_HEADERS[idx].to_owned()
            };
            let yaml = format!("secretName: WEBHOOK_SEC\ndeliveryIdHeader: {hdr}\n");
            prop_assert!(parse_webhook("test-hook", &yaml).is_err());
        }
    }
}
