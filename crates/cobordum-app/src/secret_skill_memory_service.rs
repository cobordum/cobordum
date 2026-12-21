use crate::audit_service::AuditService;
use crate::context::AppDeps;
use bytes::Bytes;
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::audit::{AuditCategory, AuditOutcome};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::memory::{
    MAX_MEMORY_FILE_BYTES, MemoryFileEntry, MemoryStore, check_memory_write_cas, content_digest,
    validate_memory_path, validate_memory_store_name,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{Action, AuthContext};
use cobordum_domain::secret::{
    EncryptedSecretEnvelope, SecretEnvelopeAad, SecretGrant, SecretKind, SecretManagementKind,
    SecretMetadata, SecretOwnerKind, validate_secret_payload,
};
use cobordum_domain::skill::{
    SKILL_DOWNLOAD_TOKEN_TTL_SECONDS, Skill, SkillGrant, parse_skill_frontmatter,
};
use cobordum_ports::storage::StoredResource;
use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Arc;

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
}

impl std::fmt::Debug for SecretSkillMemoryService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSkillMemoryService").finish()
    }
}

impl SecretSkillMemoryService {
    pub fn new(deps: Arc<AppDeps>, audit: AuditService) -> Self {
        Self { deps, audit }
    }

    // ==================== SECRETS ====================

    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        kind: SecretKind,
        owner_kind: SecretOwnerKind,
        owner_project_id: Option<PublicId>,
        payload: BTreeMap<String, String>,
        metadata: serde_json::Value,
    ) -> DomainResult<SecretMetadata> {
        match owner_kind {
            SecretOwnerKind::Org => ctx.require_org(org_id, Action::OrgSecretsManage)?,
            SecretOwnerKind::Project => {
                let pid = owner_project_id.ok_or_else(|| {
                    DomainError::validation("owner_project_id is required for project-owned secrets")
                })?;
                ctx.require_project(org_id, pid, Action::ProjectSecretsManage)?;
            }
            SecretOwnerKind::User => {
                ctx.require_user()?;
                ctx.require_org(org_id, Action::OrgRead)?;
            }
        }
        let payload_keys = validate_secret_payload(kind, &payload)?;
        let now = self.deps.clock.now();
        let secret_id = PublicId::new(IdKind::Secret);
        let version_id = self.deps.ids.next_uuid().to_string();

        let aad = SecretEnvelopeAad {
            schema_version: 1,
            org_id: org_id.encode(),
            secret_id: secret_id.encode(),
            version_id: version_id.clone(),
            version_number: 1,
            kind,
            payload_keys: payload_keys.clone(),
        };
        let envelope = self.deps.secret_crypto.encrypt_payload(&aad, &payload)?;

        let meta = SecretMetadata {
            id: secret_id,
            org_id,
            name: name.trim().to_owned(),
            kind,
            owner_kind,
            owner_project_id,
            owner_user_id: (owner_kind == SecretOwnerKind::User).then_some(ctx.principal_id),
            management_kind: SecretManagementKind::Tenant,
            current_version_number: 1,
            payload_keys,
            metadata,
            created_at: now,
            updated_at: now,
        };

        self.deps
            .resources
            .upsert(StoredResource {
                id: secret_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: owner_project_id.map(|p| p.encode()),
                parent_id: Some(version_id.clone()),
                kind: KIND_SECRET.to_owned(),
                name: Some(meta.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&meta)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        self.deps
            .resources
            .upsert(StoredResource {
                id: format!("{}:1", secret_id.encode()),
                org_id: Some(org_id.encode()),
                project_id: owner_project_id.map(|p| p.encode()),
                parent_id: Some(secret_id.encode()),
                kind: KIND_SECRET_VERSION.to_owned(),
                name: Some(version_id),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&envelope)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;

        let _ = self
            .audit
            .record(
                Some(org_id),
                owner_project_id,
                Some(ctx.principal_id),
                AuditCategory::Secret,
                "secret.created",
                Some(secret_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": meta.name, "kind": kind, "owner_kind": owner_kind}),
            )
            .await;

        Ok(meta)
    }

    pub async fn decrypt_secret_internal(
        &self,
        org_id: PublicId,
        secret_id: PublicId,
    ) -> DomainResult<BTreeMap<String, String>> {
        let sec_rec = self
            .deps
            .resources
            .get(KIND_SECRET, &secret_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("secret not found"))?;
        if sec_rec.org_id.as_deref() != Some(&org_id.encode()) {
            return Err(DomainError::not_found("secret not found in org"));
        }
        let meta: SecretMetadata = serde_json::from_value(sec_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let ver_rec = self
            .deps
            .resources
            .get(
                KIND_SECRET_VERSION,
                &format!("{}:{}", secret_id.encode(), meta.current_version_number),
            )
            .await?
            .ok_or_else(|| DomainError::internal("missing encrypted secret version"))?;
        let version_id = ver_rec.name.unwrap_or_default();
        let envelope: EncryptedSecretEnvelope = serde_json::from_value(ver_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let aad = SecretEnvelopeAad {
            schema_version: 1,
            org_id: org_id.encode(),
            secret_id: secret_id.encode(),
            version_id,
            version_number: meta.current_version_number,
            kind: meta.kind,
            payload_keys: meta.payload_keys,
        };
        self.deps.secret_crypto.decrypt_payload(&aad, &envelope)
    }

    pub async fn add_secret_version(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        secret_id: PublicId,
        payload: BTreeMap<String, String>,
    ) -> DomainResult<SecretMetadata> {
        ctx.require_org(org_id, Action::OrgSecretsManage)?;
        let sec_rec = self
            .deps
            .resources
            .get(KIND_SECRET, &secret_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("secret not found"))?;
        if sec_rec.org_id.as_deref() != Some(&org_id.encode()) {
            return Err(DomainError::not_found("secret not found in org"));
        }
        let mut meta: SecretMetadata = serde_json::from_value(sec_rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let payload_keys = validate_secret_payload(meta.kind, &payload)?;
        let next_ver = meta.current_version_number + 1;
        let version_id = self.deps.ids.next_uuid().to_string();
        let now = self.deps.clock.now();
        let aad = SecretEnvelopeAad {
            schema_version: 1,
            org_id: org_id.encode(),
            secret_id: secret_id.encode(),
            version_id: version_id.clone(),
            version_number: next_ver,
            kind: meta.kind,
            payload_keys: payload_keys.clone(),
        };
        let envelope = self.deps.secret_crypto.encrypt_payload(&aad, &payload)?;
        meta.current_version_number = next_ver;
        meta.payload_keys = payload_keys;
        meta.updated_at = now;

        self.deps
            .resources
            .upsert(StoredResource {
                id: secret_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: meta.owner_project_id.map(|p| p.encode()),
                parent_id: Some(version_id.clone()),
                kind: KIND_SECRET.to_owned(),
                name: Some(meta.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&meta)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: meta.created_at,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        self.deps
            .resources
            .upsert(StoredResource {
                id: format!("{}:{next_ver}", secret_id.encode()),
                org_id: Some(org_id.encode()),
                project_id: meta.owner_project_id.map(|p| p.encode()),
                parent_id: Some(secret_id.encode()),
                kind: KIND_SECRET_VERSION.to_owned(),
                name: Some(version_id),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&envelope)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                meta.owner_project_id,
                Some(ctx.principal_id),
                AuditCategory::Secret,
                "secret.version_added",
                Some(secret_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"version_number": next_ver}),
            )
            .await;
        Ok(meta)
    }

    pub async fn grant_secret_to_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        secret_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<SecretGrant> {
        ctx.require_org(org_id, Action::OrgSecretsManage)?;
        let sec = self
            .deps
            .resources
            .get(KIND_SECRET, &secret_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("secret not found"))?;
        if sec.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("secret not found in organization"));
        }
        let proj = self
            .deps
            .resources
            .get(
                crate::auth_org_service::KIND_PROJECT,
                &project_id.encode(),
            )
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if proj.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("project not found in organization"));
        }
        let now = self.deps.clock.now();
        let grant = SecretGrant {
            id: PublicId::new(IdKind::SecretGrant),
            org_id,
            secret_id,
            project_id,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: grant.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(secret_id.encode()),
                kind: KIND_SECRET_GRANT.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&grant)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(grant)
    }

    // ==================== SKILLS ====================

    pub async fn create_or_update_skill(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        owner_kind: SecretOwnerKind,
        owner_project_id: Option<PublicId>,
        skill_md: &str,
        archive_bytes: Bytes,
    ) -> DomainResult<Skill> {
        // Enforce strict RBAC on skill creation
        match owner_kind {
            SecretOwnerKind::Org => ctx.require_org(org_id, Action::OrgManage)?,
            SecretOwnerKind::Project => {
                let pid = owner_project_id.ok_or_else(|| {
                    DomainError::validation("owner_project_id is required for project-owned skills")
                })?;
                ctx.require_project(org_id, pid, Action::ProjectManage)?;
            }
            SecretOwnerKind::User => {
                ctx.require_user()?;
                ctx.require_org(org_id, Action::OrgRead)?;
            }
        }
        let (name, description) = parse_skill_frontmatter(skill_md)?;
        let now = self.deps.clock.now();
        let skill_id = PublicId::new(IdKind::Skill);
        let rev_id = PublicId::new(IdKind::SkillRevision);
        let blob_key = format!("skills/{}/{}", skill_id.encode(), rev_id.encode());
        let digest = self.deps.blobs.put_blob(&blob_key, archive_bytes).await?;

        let skill = Skill {
            id: skill_id,
            org_id,
            name: name.clone(),
            description,
            owner_kind,
            owner_project_id,
            owner_user_id: (owner_kind == SecretOwnerKind::User).then_some(ctx.principal_id),
            current_revision_id: rev_id,
            current_revision_number: 1,
            archive_digest: digest,
            skill_md: Some(skill_md.to_owned()),
            files: vec!["SKILL.md".to_owned()],
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: skill_id.encode(),
                org_id: Some(org_id.encode()),
                project_id: owner_project_id.map(|p| p.encode()),
                parent_id: Some(org_id.encode()),
                kind: KIND_SKILL.to_owned(),
                name: Some(name),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&skill)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(skill)
    }

    pub fn sign_skill_download_token(
        &self,
        skill_id: PublicId,
        revision_id: PublicId,
        machine_id: PublicId,
    ) -> DomainResult<(String, i64)> {
        let expires_at = self.deps.clock.now().timestamp() + SKILL_DOWNLOAD_TOKEN_TTL_SECONDS;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(&self.deps.config.skill_download_signing_key)
            .map_err(|_| DomainError::internal("invalid skill download signing key"))?;
        let msg = format!(
            "v1\n{}\n{}\n{}\n{}",
            skill_id.encode(),
            revision_id.encode(),
            machine_id.encode(),
            expires_at
        );
        mac.update(msg.as_bytes());
        Ok((hex::encode(mac.finalize().into_bytes()), expires_at))
    }

    pub async fn grant_skill_to_project(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        skill_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<SkillGrant> {
        ctx.require_org(org_id, Action::OrgManage)?;
        let skill = self
            .deps
            .resources
            .get(KIND_SKILL, &skill_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("skill not found"))?;
        if skill.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("skill not found in organization"));
        }
        let proj = self
            .deps
            .resources
            .get(
                crate::auth_org_service::KIND_PROJECT,
                &project_id.encode(),
            )
            .await?
            .ok_or_else(|| DomainError::not_found("project not found"))?;
        if proj.org_id.as_deref() != Some(org_id.encode().as_str()) {
            return Err(DomainError::not_found("project not found in organization"));
        }
        let now = self.deps.clock.now();
        let grant = SkillGrant {
            id: PublicId::new(IdKind::SkillGrant),
            org_id,
            skill_id,
            project_id,
            created_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: grant.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(skill_id.encode()),
                kind: KIND_SKILL_GRANT.to_owned(),
                name: None,
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&grant)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(grant)
    }

    // ==================== VIRTUAL MEMORY STORES (ZERO RWX PVC!) ====================

    pub async fn create_memory_store(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        description: &str,
        agent_access: MemoryStoreAccess,
    ) -> DomainResult<MemoryStore> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        validate_memory_store_name(name)?;
        if self
            .deps
            .resources
            .find_by_name(
                KIND_MEMORY_STORE,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                name,
            )
            .await?
            .is_some()
        {
            return Err(DomainError::conflict(format!(
                "memory store '{name}' already exists in project"
            )));
        }
        let now = self.deps.clock.now();
        let store = MemoryStore {
            id: PublicId::new(IdKind::MemoryStore),
            org_id,
            project_id,
            name: name.to_owned(),
            description: description.to_owned(),
            agent_access,
            file_count: 0,
            created_at: now,
            updated_at: now,
        };
        self.deps
            .resources
            .upsert(StoredResource {
                id: store.id.encode(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(project_id.encode()),
                kind: KIND_MEMORY_STORE.to_owned(),
                name: Some(store.name.clone()),
                state: Some("active".to_owned()),
                payload: serde_json::to_value(&store)
                    .map_err(|e| DomainError::internal(e.to_string()))?,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            })
            .await?;
        Ok(store)
    }

    pub async fn get_memory_store_by_name(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
    ) -> DomainResult<Option<MemoryStore>> {
        let Some(rec) = self
            .deps
            .resources
            .find_by_name(
                KIND_MEMORY_STORE,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                name,
            )
            .await?
        else {
            return Ok(None);
        };
        serde_json::from_value(rec.payload)
            .map(Some)
            .map_err(|e| DomainError::internal(e.to_string()))
    }

    pub async fn write_memory_file_cas(
        &self,
        store_id: PublicId,
        raw_path: &str,
        content: Bytes,
        expected_digest: Option<&str>,
        force: bool,
    ) -> DomainResult<(String, String)> {
        let path = validate_memory_path(raw_path)?;
        if content.len() > MAX_MEMORY_FILE_BYTES {
            return Err(DomainError::new(
                ErrorCode::RequestTooLarge,
                "memory file exceeds 10 MiB limit",
            ));
        }
        let new_digest = content_digest(&content);
        let existing = self.deps.memory_files.read_file(store_id, &path).await?;
        let existing_digest = existing.as_ref().map(|(_, d)| d.as_str());
        let should_write = if force {
            true
        } else {
            check_memory_write_cas(existing_digest, expected_digest, &new_digest)?
        };
        if should_write {
            self.deps
                .memory_files
                .write_file(store_id, &path, content, &new_digest)
                .await?;
        }
        Ok((path, new_digest))
    }

    pub async fn read_memory_file(
        &self,
        store_id: PublicId,
        raw_path: &str,
    ) -> DomainResult<(Bytes, String)> {
        let path = validate_memory_path(raw_path)?;
        self.deps
            .memory_files
            .read_file(store_id, &path)
            .await?
            .ok_or_else(|| DomainError::new(ErrorCode::PathNotFound, "memory file not found"))
    }

    pub async fn list_memory_files(
        &self,
        store_id: PublicId,
        prefix: Option<&str>,
    ) -> DomainResult<Vec<MemoryFileEntry>> {
        let files = self.deps.memory_files.list_files(store_id, prefix).await?;
        Ok(files
            .into_iter()
            .map(|(path, size_bytes, digest, updated_at)| MemoryFileEntry {
                path,
                size_bytes,
                digest,
                updated_at,
            })
            .collect())
    }

    pub async fn delete_memory_file_cas(
        &self,
        store_id: PublicId,
        raw_path: &str,
        expected_digest: Option<&str>,
    ) -> DomainResult<()> {
        let path = validate_memory_path(raw_path)?;
        let Some((_, current)) = self.deps.memory_files.read_file(store_id, &path).await? else {
            return Err(DomainError::new(ErrorCode::PathNotFound, "memory file not found"));
        };
        match expected_digest {
            Some(exp) if exp == current => {
                self.deps.memory_files.delete_file(store_id, &path).await?;
                Ok(())
            }
            _ => Err(DomainError::new(
                ErrorCode::FileContentConflict,
                "expected_digest mismatch when deleting memory file",
            )
            .with_digest(current)),
        }
    }

    /// In-process Rust regex search over virtual memory store (eliminates `rg` + `chroot-sandbox` + RWX PVC!).
    pub async fn search_memory_store(
        &self,
        store_id: PublicId,
        pattern: &str,
        case_insensitive: bool,
        limit: usize,
    ) -> DomainResult<Vec<serde_json::Value>> {
        let re_str = if case_insensitive {
            format!("(?i){pattern}")
        } else {
            pattern.to_owned()
        };
        let re = Regex::new(&re_str)
            .map_err(|e| DomainError::validation(format!("invalid search regex: {e}")))?;
        let files = self.deps.memory_files.list_files(store_id, None).await?;
        let mut matches = Vec::new();
        for (path, _, _, _) in files {
            if let Some((bytes, _)) = self.deps.memory_files.read_file(store_id, &path).await? {
                let text = String::from_utf8_lossy(&bytes);
                for (line_idx, line) in text.lines().enumerate() {
                    if re.is_match(line) {
                        matches.push(serde_json::json!({
                            "path": path,
                            "line": line_idx + 1,
                            "snippet": line.chars().take(256).collect::<String>(),
                        }));
                        if matches.len() >= limit.clamp(1, 100) {
                            return Ok(matches);
                        }
                    }
                }
            }
        }
        Ok(matches)
    }
}
