//! Local filesystem adapter implementing `FactoryTreeLoaderPort` for Open Factory Spec (OFS v0.2.0).
//!
//! Security & DoS invariants enforced strictly:
//! - Uses `std::fs::symlink_metadata` on root and EVERY directory/file entry — refuses ANY symlink
//!   (never follows symlinks per OFS SPEC §2).
//! - Defeats symlink TOCTOU swaps on Unix by opening the file and verifying `file.metadata()`
//!   matches the pre-stat `(dev, ino)` and `is_file()`.
//! - Reads files bounded via `Read::take(MAX_OFS_FILE_BYTES + 1)` so huge files never OOM RAM.
//! - Skips `.git` directory only.
//! - Normalizes relative POSIX paths (`/`) and rejects `..`, control characters, or paths escaping root.
//! - Enforces `MAX_DIR_DEPTH` (32), `MAX_WALKED_ENTRIES` (4096), `MAX_IMPORTED_SOURCES` (32),
//!   `MAX_OFS_BUNDLE_FILES` (512 per bundle), `MAX_OFS_FILE_BYTES` (2 MiB per file), and
//!   cumulative `MAX_OFS_BUNDLE_TOTAL_FILES` (2048) + `MAX_OFS_BUNDLE_TOTAL_BYTES` (16 MiB).
//! - Counts skipped binary/non-UTF-8 files against `MAX_WALKED_ENTRIES` and `total_bytes_read`
//!   so binary-file churn DoS is impossible.
//! - Normalizes `CRLF`/`CR` -> `LF` on UTF-8 files; fails on invalid UTF-8 in OFS text files
//!   (`.yaml`, `.yml`, `.md`, `.json`) and skips non-UTF-8 binary assets outside OFS text files.

use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::open_factory::{
    MAX_IMPORTED_SOURCES, MAX_OFS_BUNDLE_FILES, MAX_OFS_BUNDLE_TOTAL_BYTES,
    MAX_OFS_BUNDLE_TOTAL_FILES, MAX_OFS_FILE_BYTES, OpenFactoryBundle,
    validate_relative_posix_path,
};
use cobordum_ports::factory_tree::FactoryTreeLoaderPort;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Hard maximum directory nesting depth while walking an OFS tree.
pub const MAX_DIR_DEPTH: usize = 32;

/// Hard maximum filesystem entries visited across root + all imported source dirs.
pub const MAX_WALKED_ENTRIES: usize = 4_096;

#[derive(Debug, Default)]
struct WalkBudget {
    walked_entries: usize,
    total_files: usize,
    total_bytes: usize,
}

impl WalkBudget {
    fn account_entry(&mut self, rel_path: &str) -> DomainResult<()> {
        self.walked_entries = self.walked_entries.saturating_add(1);
        if self.walked_entries > MAX_WALKED_ENTRIES {
            return Err(DomainError::validation(format!(
                "factory tree exceeded MAX_WALKED_ENTRIES ({MAX_WALKED_ENTRIES}) at '{rel_path}'"
            )));
        }
        Ok(())
    }

    fn account_bytes_read(&mut self, bytes: usize, rel_path: &str) -> DomainResult<()> {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        if self.total_bytes > MAX_OFS_BUNDLE_TOTAL_BYTES {
            return Err(DomainError::validation(format!(
                "cumulative factory bundle bytes exceeded MAX_OFS_BUNDLE_TOTAL_BYTES ({MAX_OFS_BUNDLE_TOTAL_BYTES}) at '{rel_path}'"
            )));
        }
        Ok(())
    }

    fn account_bundle_file(&mut self, rel_path: &str) -> DomainResult<()> {
        self.total_files = self.total_files.saturating_add(1);
        if self.total_files > MAX_OFS_BUNDLE_TOTAL_FILES {
            return Err(DomainError::validation(format!(
                "cumulative factory bundle files exceeded MAX_OFS_BUNDLE_TOTAL_FILES ({MAX_OFS_BUNDLE_TOTAL_FILES}) at '{rel_path}'"
            )));
        }
        Ok(())
    }
}

/// Concrete local filesystem loader for Open Factory Spec directory trees.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalFsFactoryTreeAdapter;

impl LocalFsFactoryTreeAdapter {
    /// Creates a new `LocalFsFactoryTreeAdapter`.
    pub fn new() -> Self {
        Self
    }

    fn load_single_tree(root: &Path, budget: &mut WalkBudget) -> DomainResult<OpenFactoryBundle> {
        let root_meta = std::fs::symlink_metadata(root).map_err(|e| {
            DomainError::validation(format!(
                "failed to stat factory root '{}': {e}",
                root.display()
            ))
        })?;
        if root_meta.file_type().is_symlink() {
            return Err(DomainError::validation(format!(
                "factory root '{}' must not be a symlink (OFS SPEC §2)",
                root.display()
            )));
        }
        if !root_meta.is_dir() {
            return Err(DomainError::validation(format!(
                "factory root '{}' is not a directory",
                root.display()
            )));
        }
        let canonical_root = std::fs::canonicalize(root).map_err(|e| {
            DomainError::validation(format!(
                "failed to canonicalize factory root '{}': {e}",
                root.display()
            ))
        })?;

        let mut files = BTreeMap::new();
        Self::walk_dir(&canonical_root, root, "", 0, budget, &mut files)?;
        Ok(OpenFactoryBundle {
            files,
            imported_sources: BTreeMap::new(),
        })
    }

    fn walk_dir(
        canonical_root: &Path,
        dir: &Path,
        rel_prefix: &str,
        depth: usize,
        budget: &mut WalkBudget,
        files: &mut BTreeMap<String, String>,
    ) -> DomainResult<()> {
        if depth > MAX_DIR_DEPTH {
            return Err(DomainError::validation(format!(
                "factory tree directory nesting depth exceeded MAX_DIR_DEPTH ({MAX_DIR_DEPTH}) at '{rel_prefix}'"
            )));
        }

        let read_dir = std::fs::read_dir(dir).map_err(|e| {
            DomainError::validation(format!("failed to read directory '{}': {e}", dir.display()))
        })?;

        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in read_dir {
            if budget.walked_entries.saturating_add(entries.len()) >= MAX_WALKED_ENTRIES {
                return Err(DomainError::validation(format!(
                    "factory tree entry count exceeded MAX_WALKED_ENTRIES ({MAX_WALKED_ENTRIES}) while scanning '{}'",
                    dir.display()
                )));
            }
            let entry = entry_res.map_err(|e| {
                DomainError::validation(format!(
                    "failed to iterate directory '{}': {e}",
                    dir.display()
                ))
            })?;
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                return Err(DomainError::validation(format!(
                    "directory '{}' contains non-UTF-8 entry name",
                    dir.display()
                )));
            };
            entries.push((name.to_owned(), entry.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in entries {
            if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
                return Err(DomainError::validation(format!(
                    "invalid path segment '{name}' inside factory tree"
                )));
            }
            if name.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
                return Err(DomainError::validation(format!(
                    "path segment '{name}' contains NUL or control characters"
                )));
            }

            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };

            budget.account_entry(&rel_path)?;

            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                DomainError::validation(format!(
                    "failed to stat '{}' inside factory tree: {e}",
                    rel_path
                ))
            })?;
            let ft = meta.file_type();

            // Strictly refuse ANY symlink anywhere in the factory tree (OFS SPEC §2).
            if ft.is_symlink() {
                return Err(DomainError::validation(format!(
                    "symlink '{}' is forbidden inside Open Factory tree (OFS SPEC §2)",
                    rel_path
                )));
            }

            // Skip `.git` directory only.
            if ft.is_dir() && name == ".git" {
                continue;
            }

            // Defense-in-depth containment check against canonical root.
            let canonical_entry = std::fs::canonicalize(&path).map_err(|e| {
                DomainError::validation(format!(
                    "failed to canonicalize '{}' inside factory tree: {e}",
                    rel_path
                ))
            })?;
            if !canonical_entry.starts_with(canonical_root) {
                return Err(DomainError::validation(format!(
                    "path '{}' escapes factory root",
                    rel_path
                )));
            }

            if ft.is_dir() {
                Self::walk_dir(canonical_root, &path, &rel_path, depth + 1, budget, files)?;
            } else if ft.is_file() {
                validate_relative_posix_path(&rel_path)?;
                if meta.len() > MAX_OFS_FILE_BYTES as u64 {
                    return Err(DomainError::validation(format!(
                        "file '{rel_path}' size {} bytes exceeds MAX_OFS_FILE_BYTES ({MAX_OFS_FILE_BYTES})",
                        meta.len()
                    )));
                }

                // Open and verify the opened file descriptor matches the non-symlink stat
                // (defeating TOCTOU symlink swap) and read bounded via `take(MAX_OFS_FILE_BYTES + 1)`.
                let file = std::fs::File::open(&path).map_err(|e| {
                    DomainError::validation(format!("failed to open '{rel_path}': {e}"))
                })?;
                let fd_meta = file.metadata().map_err(|e| {
                    DomainError::validation(format!("failed to fstat '{rel_path}': {e}"))
                })?;
                if !fd_meta.is_file() {
                    return Err(DomainError::validation(format!(
                        "path '{rel_path}' changed type during open (TOCTOU rejected)"
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
                        return Err(DomainError::validation(format!(
                            "path '{rel_path}' changed inode during open (symlink TOCTOU rejected)"
                        )));
                    }
                }
                if fd_meta.len() > MAX_OFS_FILE_BYTES as u64 {
                    return Err(DomainError::validation(format!(
                        "file '{rel_path}' size {} bytes exceeds MAX_OFS_FILE_BYTES ({MAX_OFS_FILE_BYTES})",
                        fd_meta.len()
                    )));
                }

                let initial_cap = (fd_meta.len() as usize).min(MAX_OFS_FILE_BYTES);
                let mut raw_bytes = Vec::with_capacity(initial_cap);
                file.take((MAX_OFS_FILE_BYTES as u64).saturating_add(1))
                    .read_to_end(&mut raw_bytes)
                    .map_err(|e| {
                        DomainError::validation(format!("failed to read '{rel_path}': {e}"))
                    })?;
                if raw_bytes.len() > MAX_OFS_FILE_BYTES {
                    return Err(DomainError::validation(format!(
                        "file '{rel_path}' size {} bytes exceeds MAX_OFS_FILE_BYTES ({MAX_OFS_FILE_BYTES})",
                        raw_bytes.len()
                    )));
                }

                // Count ALL bytes read (including skipped non-UTF-8 binary assets) against the
                // cumulative byte budget to prevent binary-churn DoS.
                budget.account_bytes_read(raw_bytes.len(), &rel_path)?;

                match String::from_utf8(raw_bytes) {
                    Ok(text) => {
                        if files.len() >= MAX_OFS_BUNDLE_FILES {
                            return Err(DomainError::validation(format!(
                                "factory tree exceeds MAX_OFS_BUNDLE_FILES ({MAX_OFS_BUNDLE_FILES})"
                            )));
                        }
                        budget.account_bundle_file(&rel_path)?;
                        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
                        files.insert(rel_path, normalized);
                    }
                    Err(_) => {
                        if is_ofs_text_file(&rel_path) {
                            return Err(DomainError::validation(format!(
                                "OFS file '{rel_path}' must be valid UTF-8"
                            )));
                        }
                        // Non-UTF-8 binary asset outside OFS text paths is skipped cleanly
                        // (already accounted against MAX_WALKED_ENTRIES and total_bytes).
                    }
                }
            } else {
                return Err(DomainError::validation(format!(
                    "unsupported special filesystem entry '{rel_path}' inside factory tree"
                )));
            }
        }

        Ok(())
    }
}

fn is_ofs_text_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".md")
        || lower.ends_with(".json")
}

fn validate_import_alias(alias: &str) -> DomainResult<()> {
    if alias.is_empty()
        || alias == "."
        || alias == ".."
        || alias == "warp"
        || alias == "team"
        || alias.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || alias.chars().any(|c| {
            c.is_whitespace() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '[' | ']' | '@')
        })
    {
        return Err(DomainError::validation(format!(
            "invalid import alias '{alias}'"
        )));
    }
    Ok(())
}

impl FactoryTreeLoaderPort for LocalFsFactoryTreeAdapter {
    fn load_factory_tree(
        &self,
        root_path: &str,
        imported_source_dirs: &BTreeMap<String, String>,
    ) -> DomainResult<OpenFactoryBundle> {
        if imported_source_dirs.len() > MAX_IMPORTED_SOURCES {
            return Err(DomainError::validation(format!(
                "imported_source_dirs count {} exceeds MAX_IMPORTED_SOURCES ({MAX_IMPORTED_SOURCES})",
                imported_source_dirs.len()
            )));
        }

        let mut budget = WalkBudget::default();
        let mut bundle = Self::load_single_tree(Path::new(root_path), &mut budget)?;
        for (alias, dir_path) in imported_source_dirs {
            validate_import_alias(alias)?;
            let imported =
                Self::load_single_tree(Path::new(dir_path), &mut budget).map_err(|e| {
                    DomainError::validation(format!(
                        "failed to load imported source '{alias}' from '{dir_path}': {}",
                        e.message
                    ))
                })?;
            bundle.imported_sources.insert(alias.clone(), imported);
        }
        Ok(bundle)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_domain::open_factory::compile_open_factory;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn loads_reference_open_factory_and_shared_imports() {
        let root = repo_root();
        let factory_dir = root.join("examples/open-factory");
        let shared_dir = root.join("examples/open-factory-shared");

        let mut imports = BTreeMap::new();
        imports.insert(
            "shared".to_owned(),
            shared_dir.to_string_lossy().into_owned(),
        );

        let loader = LocalFsFactoryTreeAdapter::new();
        let bundle = loader
            .load_factory_tree(&factory_dir.to_string_lossy(), &imports)
            .unwrap();

        assert!(bundle.files.contains_key("factory.yaml"));
        assert!(bundle.files.contains_key("workers/foreman/worker.md"));
        assert!(bundle.files.contains_key("hooks/factory-policy/hooks.json"));
        assert!(bundle.imported_sources.contains_key("shared"));
        assert!(
            bundle.imported_sources["shared"]
                .files
                .contains_key("warp-factory-component-exports.yaml")
        );

        let compiled = compile_open_factory(&bundle).unwrap();
        let (portable, local) = loader
            .load_and_compile_factory(&factory_dir.to_string_lossy(), &imports)
            .unwrap();
        assert_eq!(local, compiled);
        assert_eq!(compile_open_factory(&portable).unwrap(), compiled);
        assert!(
            portable
                .files
                .contains_key("hooks/factory-policy/hooks.json")
        );
        assert!(portable.files.contains_key("stages/triage.md"));
        assert_eq!(
            portable.imported_sources.contains_key("shared"),
            compiled.imports.contains_key("shared")
        );
        assert_eq!(compiled.manifest.name, "cobordum-reference-factory");
        assert_eq!(compiled.foreman_worker, "foreman");
        assert!(compiled.blueprint.is_some());
        assert_eq!(compiled.scorers.len(), 2);
        assert_eq!(compiled.benchmarks.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_file_and_directory_inside_factory_tree() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret_file = outside.path().join("outside.txt");
        std::fs::write(&secret_file, "top-secret").unwrap();

        std::fs::write(
            dir.path().join("factory.yaml"),
            "schemaVersion: \"0.2.0\"\nname: symlink-test\nrepositories:\n  - owner: o\n    name: r\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("workers/foreman")).unwrap();
        std::fs::write(
            dir.path().join("workers/foreman/worker.md"),
            "---\nworkerRole: foreman\n---\nPrompt\n",
        )
        .unwrap();

        // File symlink must be rejected.
        let link_path = dir.path().join("workers/foreman/leak.md");
        std::os::unix::fs::symlink(&secret_file, &link_path).unwrap();

        let loader = LocalFsFactoryTreeAdapter::new();
        let err = loader
            .load_factory_tree(&dir.path().to_string_lossy(), &BTreeMap::new())
            .unwrap_err();
        assert!(
            err.message.contains("symlink"),
            "expected symlink error, got: {}",
            err.message
        );

        // Replace with a directory symlink and confirm it is also rejected.
        std::fs::remove_file(&link_path).unwrap();
        let dir_link = dir.path().join("escaped_dir");
        std::os::unix::fs::symlink(outside.path(), &dir_link).unwrap();
        let err2 = loader
            .load_factory_tree(&dir.path().to_string_lossy(), &BTreeMap::new())
            .unwrap_err();
        assert!(
            err2.message.contains("symlink"),
            "expected dir symlink error, got: {}",
            err2.message
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_root_directory_and_symlink_in_imported_source() {
        let parent = tempfile::tempdir().unwrap();
        let real_root = parent.path().join("real-factory");
        std::fs::create_dir_all(&real_root).unwrap();
        std::fs::write(
            real_root.join("factory.yaml"),
            "schemaVersion: \"0.2.0\"\nname: symroot\nrepositories:\n  - owner: o\n    name: r\n",
        )
        .unwrap();

        let root_link = parent.path().join("link-factory");
        std::os::unix::fs::symlink(&real_root, &root_link).unwrap();

        let loader = LocalFsFactoryTreeAdapter::new();
        let err = loader
            .load_factory_tree(&root_link.to_string_lossy(), &BTreeMap::new())
            .unwrap_err();
        assert!(
            err.message.contains("symlink"),
            "expected symlinked root rejection, got: {}",
            err.message
        );

        // Symlink inside imported_source_dirs must also be rejected!
        let shared = parent.path().join("shared-dir");
        std::fs::create_dir_all(&shared).unwrap();
        let outside_file = parent.path().join("outside.yaml");
        std::fs::write(&outside_file, "secret: true\n").unwrap();
        std::os::unix::fs::symlink(&outside_file, shared.join("escape.yaml")).unwrap();

        let mut imports = BTreeMap::new();
        imports.insert("shared".to_owned(), shared.to_string_lossy().into_owned());
        let err_imp = loader
            .load_factory_tree(&real_root.to_string_lossy(), &imports)
            .unwrap_err();
        assert!(
            err_imp.message.contains("symlink"),
            "expected symlink inside import rejection, got: {}",
            err_imp.message
        );
    }

    #[test]
    fn rejects_invalid_utf8_in_ofs_files_but_skips_binary_assets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("factory.yaml"),
            "schemaVersion: \"0.2.0\"\nname: utf8-test\nrepositories:\n  - owner: o\n    name: r\n",
        )
        .unwrap();
        // Non-UTF-8 binary asset outside OFS extensions is skipped cleanly
        std::fs::write(
            dir.path().join("logo.png"),
            [0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE],
        )
        .unwrap();

        let loader = LocalFsFactoryTreeAdapter::new();
        let ok_bundle = loader
            .load_factory_tree(&dir.path().to_string_lossy(), &BTreeMap::new())
            .unwrap();
        assert!(ok_bundle.files.contains_key("factory.yaml"));
        assert!(!ok_bundle.files.contains_key("logo.png"));

        // Invalid UTF-8 in .md / .yaml / .json must be rejected!
        for bad_name in ["broken.yaml", "broken.md", "broken.json"] {
            let bad_path = dir.path().join(bad_name);
            std::fs::write(&bad_path, [0xFF, 0xFE, 0xFD]).unwrap();
            let err = loader
                .load_factory_tree(&dir.path().to_string_lossy(), &BTreeMap::new())
                .unwrap_err();
            assert!(
                err.message.contains("UTF-8"),
                "expected UTF-8 error for {bad_name}, got: {}",
                err.message
            );
            std::fs::remove_file(&bad_path).unwrap();
        }
    }

    #[test]
    fn rejects_invalid_import_aliases() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("factory.yaml"),
            "schemaVersion: \"0.2.0\"\nname: alias-test\nrepositories:\n  - owner: o\n    name: r\n",
        )
        .unwrap();
        let shared = tempfile::tempdir().unwrap();
        let loader = LocalFsFactoryTreeAdapter::new();

        for bad_alias in [
            "",
            "../evil",
            "a/b",
            "a:b",
            "warp",
            "team",
            "has space",
            "a@b",
        ] {
            let mut imports = BTreeMap::new();
            imports.insert(
                bad_alias.to_owned(),
                shared.path().to_string_lossy().into_owned(),
            );
            let err = loader
                .load_factory_tree(&dir.path().to_string_lossy(), &imports)
                .unwrap_err();
            assert!(
                err.message.contains("invalid import alias"),
                "expected invalid import alias error for '{bad_alias}', got: {}",
                err.message
            );
        }
    }

    #[test]
    fn enforces_max_file_bytes_and_max_bundle_files_caps() {
        let loader = LocalFsFactoryTreeAdapter::new();

        // 1. Exceeding MAX_OFS_FILE_BYTES (2 MiB)
        let big_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            big_dir.path().join("factory.yaml"),
            "schemaVersion: \"0.2.0\"\nname: big\nrepositories:\n  - owner: o\n    name: r\n",
        )
        .unwrap();
        let big_payload = vec![b'a'; MAX_OFS_FILE_BYTES + 1];
        std::fs::write(big_dir.path().join("huge.md"), big_payload).unwrap();
        let err_big = loader
            .load_factory_tree(&big_dir.path().to_string_lossy(), &BTreeMap::new())
            .unwrap_err();
        assert!(
            err_big.message.contains("MAX_OFS_FILE_BYTES"),
            "expected MAX_OFS_FILE_BYTES error, got: {}",
            err_big.message
        );

        // 2. Exceeding MAX_OFS_BUNDLE_FILES (512)
        let many_dir = tempfile::tempdir().unwrap();
        for idx in 0..=MAX_OFS_BUNDLE_FILES {
            std::fs::write(many_dir.path().join(format!("f_{idx:04}.txt")), "ok").unwrap();
        }
        let err_many = loader
            .load_factory_tree(&many_dir.path().to_string_lossy(), &BTreeMap::new())
            .unwrap_err();
        assert!(
            err_many.message.contains("MAX_OFS_BUNDLE_FILES"),
            "expected MAX_OFS_BUNDLE_FILES error, got: {}",
            err_many.message
        );
    }

    #[test]
    fn skips_git_directory_and_normalizes_crlf() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git/objects")).unwrap();
        std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            dir.path().join("factory.yaml"),
            "schemaVersion: \"0.2.0\"\r\nname: crlf-test\r\nrepositories:\r\n  - owner: o\r\n    name: r\r\n",
        )
        .unwrap();

        let loader = LocalFsFactoryTreeAdapter::new();
        let bundle = loader
            .load_factory_tree(&dir.path().to_string_lossy(), &BTreeMap::new())
            .unwrap();
        assert!(!bundle.files.keys().any(|k| k.starts_with(".git")));
        assert!(!bundle.files["factory.yaml"].contains('\r'));
    }
}
