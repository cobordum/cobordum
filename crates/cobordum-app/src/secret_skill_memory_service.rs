mod consumers;
mod grants;
mod inventory;
pub use inventory::{ProjectResource, ResourceGrant};
mod mcp_oauth;
pub use mcp_oauth::KIND_MCP_OAUTH_FLOW;
mod secrets;
mod skills;
use grants::granted_ids;
mod lifecycle;
use lifecycle::Owner;
pub(crate) use lifecycle::remove_owned_resource;
pub use lifecycle::{OwnerInput, OwnerInput as McpOwner, can_read_owned};
mod memory;
pub use memory::MemoryStorePatch;

use crate::audit_service::AuditService;
use crate::auth_org_service::AuthOrgService;
use crate::context::AppDeps;
use bytes::Bytes;
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::audit::{AuditCategory, AuditOutcome, AuditRecordInput};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::memory::{
    MemoryFileEntry, MemoryStore, validate_memory_path, validate_memory_store_name,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::secret::{
    EncryptedSecretEnvelope, MAX_SECRET_METADATA_BYTES, SecretEnvelopeAad, SecretGrant, SecretKind,
    SecretManagementKind, SecretMetadata, SecretOwnerKind, validate_secret_payload,
};
use cobordum_domain::skill::{
    MAX_SKILL_ARCHIVE_BYTES, SKILL_DOWNLOAD_TOKEN_TTL_SECONDS, Skill, SkillGrant,
    parse_skill_frontmatter,
};
use cobordum_ports::storage::{MemoryFileWrite, ResourceFilter, ResourceWritePort, StoredResource};
use hmac::{Hmac, KeyInit as _, Mac};
use regex::Regex;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use subtle::ConstantTimeEq;

fn encode<T: serde::Serialize>(value: &T) -> DomainResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| DomainError::internal(e.to_string()))
}

fn decode<T: serde::de::DeserializeOwned>(row: &StoredResource) -> DomainResult<T> {
    T::deserialize(&row.payload).map_err(|e| DomainError::internal(e.to_string()))
}

pub const KIND_SECRET: &str = "secret";
pub const KIND_SECRET_VERSION: &str = "secret_version";
pub const KIND_SECRET_GRANT: &str = "secret_grant";
pub const KIND_SKILL: &str = "skill";
pub const KIND_SKILL_GRANT: &str = "skill_grant";
pub const KIND_MEMORY_STORE: &str = "memory_store";

#[derive(Clone)]
pub struct SecretSkillMemoryService {
    deps: Arc<AppDeps>,
    audit: AuditService,
    auth: AuthOrgService,
}

impl std::fmt::Debug for SecretSkillMemoryService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSkillMemoryService").finish()
    }
}

impl SecretSkillMemoryService {
    pub fn new(deps: Arc<AppDeps>, audit: AuditService) -> Self {
        let auth = AuthOrgService::new(Arc::clone(&deps), audit.clone());
        Self { deps, audit, auth }
    }
}
