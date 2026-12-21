//! Hexagonal Port for loading Open Factory Spec (OFS v0.2.0) directory trees into a
//! hermetic `OpenFactoryBundle`.
//!
//! Zero concrete filesystem, HTTP, or SQL dependencies live here.

use cobordum_domain::error::DomainResult;
use cobordum_domain::open_factory::OpenFactoryBundle;
use std::collections::BTreeMap;

/// Loads an Open Factory Spec directory tree and optional imported shared-source trees
/// into a pure in-memory `OpenFactoryBundle`.
pub trait FactoryTreeLoaderPort: Send + Sync + std::fmt::Debug {
    /// Loads the Factory directory tree at `root_path` together with any optional
    /// `(alias -> local_dir_path)` imported shared-source directories.
    fn load_factory_tree(
        &self,
        root_path: &str,
        imported_source_dirs: &BTreeMap<String, String>,
    ) -> DomainResult<OpenFactoryBundle>;
}
