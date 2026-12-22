use super::*;
use cobordum_domain::identity::resource_name;

enum SecretUse {
    OrgProvider,
    MachinePool,
}

fn validate_metadata(metadata: &serde_json::Value) -> DomainResult<()> {
    let encoded = serde_json::to_vec(metadata)
        .map_err(|e| DomainError::validation(format!("invalid secret metadata: {e}")))?;
    if encoded.len() > MAX_SECRET_METADATA_BYTES {
        return Err(DomainError::new(
            ErrorCode::RequestTooLarge,
            format!("secret metadata exceeds {MAX_SECRET_METADATA_BYTES} bytes limit"),
        ));
    }
    if !metadata.as_object().is_some_and(|labels| {
        labels.len() <= 16
            && labels.iter().all(|(key, value)| {
                (1..=64).contains(&key.chars().count())
                    && value.as_str().is_some_and(|v| v.chars().count() <= 512)
            })
    }) {
        return Err(DomainError::validation("invalid secret metadata labels"));
    }
    Ok(())
}

/// Only metadata and ciphertext cross the storage boundary. The owner
/// must be authorized under the write lock before staging.
pub(crate) struct PreparedSecret {
    pub(crate) meta: SecretMetadata,
    version: StoredResource,
    pub(super) owner: Owner,
}

impl PreparedSecret {
    pub(crate) async fn stage(&self, tx: &mut dyn ResourceWritePort) -> DomainResult<()> {
        let meta = &self.meta;
        tx.insert(&StoredResource {
            id: meta.id.encode(),
            org_id: Some(meta.org_id.encode()),
            project_id: meta.owner_project_id.map(PublicId::encode),
            parent_id: Some(
                self.owner
                    .project
                    .or(self.owner.user)
                    .unwrap_or(meta.org_id)
                    .encode(),
            ),
            kind: KIND_SECRET.to_owned(),
            name: Some(meta.name.clone()),
            state: Some("active".to_owned()),
            payload: encode(meta)?,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
            deleted_at: None,
        })
        .await?;
        tx.insert(&self.version).await
    }
}

impl SecretSkillMemoryService {
    fn checked_payload_keys(
        &self,
        kind: SecretKind,
        payload: &BTreeMap<String, String>,
    ) -> DomainResult<Vec<String>> {
        let keys = validate_secret_payload(kind, payload)?;
        if kind == SecretKind::OauthTokenSet {
            for field in ["token_endpoint", "mcp_url"] {
                if let Some(url) = payload.get(field) {
                    self.deps
                        .config
                        .ssrf_policy
                        .validate_endpoint_url(url, field)?;
                }
            }
        }
        Ok(keys)
    }

    fn prepare_version(
        &self,
        meta: &SecretMetadata,
        payload: &BTreeMap<String, String>,
    ) -> DomainResult<StoredResource> {
        let version_id = self.deps.ids.next_uuid().to_string();
        let aad = SecretEnvelopeAad {
            schema_version: 1,
            org_id: meta.org_id.encode(),
            secret_id: meta.id.encode(),
            version_id: version_id.clone(),
            version_number: meta.current_version_number,
            kind: meta.kind,
            payload_keys: meta.payload_keys.clone(),
        };
        let envelope = self.deps.secret_crypto.encrypt_payload(&aad, payload)?;
        Ok(StoredResource {
            id: format!("{}:{}", meta.id, meta.current_version_number),
            org_id: Some(meta.org_id.encode()),
            project_id: meta.owner_project_id.map(PublicId::encode),
            parent_id: Some(meta.id.encode()),
            kind: KIND_SECRET_VERSION.to_owned(),
            name: Some(version_id),
            state: Some("active".to_owned()),
            payload: encode(&envelope)?,
            created_at: meta.updated_at,
            updated_at: meta.updated_at,
            deleted_at: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_secret(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        name: &str,
        kind: SecretKind,
        owner_kind: SecretOwnerKind,
        owner_project_id: Option<PublicId>,
        payload: BTreeMap<String, String>,
        metadata: serde_json::Value,
    ) -> DomainResult<PreparedSecret> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let owner = Owner::new(ctx, owner_kind, owner_project_id)?;
        let metadata = if metadata.is_null() {
            serde_json::json!({})
        } else {
            metadata
        };
        validate_metadata(&metadata)?;
        let now = self.deps.clock.now();
        let meta = SecretMetadata {
            id: PublicId::new(IdKind::Secret),
            org_id,
            name: resource_name(name)?,
            kind,
            owner_kind,
            owner_project_id,
            owner_user_id: owner.user,
            management_kind: SecretManagementKind::Tenant,
            current_version_number: 1,
            payload_keys: self.checked_payload_keys(kind, &payload)?,
            metadata,
            created_at: now,
            updated_at: now,
        };
        let version = self.prepare_version(&meta, &payload)?;
        Ok(PreparedSecret {
            meta,
            version,
            owner,
        })
    }

    /// Commit a transaction that may have staged a new secret.
    pub(crate) async fn commit_created_secret(
        &self,
        ctx: &AuthContext,
        tx: Box<dyn ResourceWritePort>,
        secret: Option<&PreparedSecret>,
    ) -> DomainResult<()> {
        let entry = secret.map(|PreparedSecret { meta, .. }| {
            self.secret_entry(
                ctx,
                meta,
                "secret.created",
                serde_json::json!({"name":meta.name,"kind":meta.kind,"owner_kind":meta.owner_kind}),
            )
        });
        self.audit
            .commit_with_audit(tx, entry.into_iter().collect())
            .await
    }

    pub(super) fn secret_entry(
        &self,
        ctx: &AuthContext,
        meta: &SecretMetadata,
        action: &str,
        details: serde_json::Value,
    ) -> AuditRecordInput {
        self.audit.succeeded(
            Some(meta.org_id),
            meta.owner_project_id,
            Some(ctx.principal_id),
            AuditCategory::Secret,
            action,
            Some(meta.id.encode()),
            details,
        )
    }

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
        let secret = self.prepare_secret(
            ctx,
            org_id,
            name,
            kind,
            owner_kind,
            owner_project_id,
            payload,
            metadata,
        )?;
        let mut tx = self
            .owner_write(ctx, org_id, secret.owner, KIND_SECRET)
            .await?;
        secret.stage(&mut *tx).await?;
        self.commit_created_secret(ctx, tx, Some(&secret)).await?;
        Ok(secret.meta)
    }

    pub async fn patch_secret(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        name: Option<&str>,
        metadata: Option<serde_json::Value>,
    ) -> DomainResult<SecretMetadata> {
        let (mut tx, prior) = self.lock_owned(ctx, org, KIND_SECRET, id).await?;
        let mut next = prior.clone();
        let mut meta: SecretMetadata = decode(&prior)?;
        if let Some(name) = name {
            meta.name = resource_name(name)?;
            next.name = Some(meta.name.clone());
        }
        if let Some(metadata) = metadata {
            validate_metadata(&metadata)?;
            meta.metadata = metadata;
        }
        meta.updated_at = self.deps.clock.now().max(meta.updated_at);
        next.payload = encode(&meta)?;
        next.updated_at = meta.updated_at;
        tx.replace(&prior, &next).await?;
        let details = serde_json::json!({"name": meta.name});
        let entry = self.secret_entry(ctx, &meta, "secret.updated", details);
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(meta)
    }

    pub async fn add_secret_version(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        secret_id: PublicId,
        payload: BTreeMap<String, String>,
    ) -> DomainResult<SecretMetadata> {
        self.rotate_secret(ctx, org_id, secret_id, None, payload)
            .await
    }

    pub async fn rotate_secret(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        secret_id: PublicId,
        expected_kind: Option<SecretKind>,
        payload: BTreeMap<String, String>,
    ) -> DomainResult<SecretMetadata> {
        ctx.require_org(org_id, Action::OrgRead)?;
        let missing = || DomainError::not_found("secret not found");
        let mut prior = self
            .deps
            .resources
            .get(KIND_SECRET, &secret_id.encode())
            .await?
            .filter(|r| r.org_id.as_deref() == Some(&org_id.encode()))
            .ok_or_else(missing)?;
        let owner = Owner::of(&prior)?;
        // Prepare the envelope outside the SQL transaction. A concurrent
        // rotation changes its version number and requires a fresh envelope.
        loop {
            let mut meta: SecretMetadata = decode(&prior)?;
            if expected_kind.is_some_and(|kind| kind != meta.kind) {
                return Err(DomainError::validation(
                    "secret kind cannot be changed by rotation",
                ));
            }
            meta.payload_keys = self.checked_payload_keys(meta.kind, &payload)?;
            meta.current_version_number = meta
                .current_version_number
                .checked_add(1)
                .filter(|&v| v > 1)
                .ok_or_else(|| {
                    DomainError::conflict("invalid or exhausted secret version number")
                })?;
            meta.updated_at = self.deps.clock.now().max(meta.updated_at);
            let version = self.prepare_version(&meta, &payload)?;
            let mut tx = self.owner_write(ctx, org_id, owner, KIND_SECRET).await?;
            let current = tx
                .lock(KIND_SECRET, &prior.id)
                .await?
                .filter(|r| r.org_id == prior.org_id)
                .ok_or_else(missing)?;
            if current != prior {
                if Owner::of(&current)? != owner {
                    return Err(DomainError::conflict("secret ownership changed"));
                }
                prior = current;
                continue;
            }
            let mut next = prior.clone();
            next.payload = encode(&meta)?;
            next.updated_at = meta.updated_at;
            tx.replace(&prior, &next).await?;
            tx.insert(&version).await?;
            let details = serde_json::json!({"version_number": meta.current_version_number});
            let entry = self.secret_entry(ctx, &meta, "secret.version_added", details);
            self.audit.commit_with_audit(tx, vec![entry]).await?;
            return Ok(meta);
        }
    }

    pub(crate) async fn decrypt_org_credential(
        &self,
        org_id: PublicId,
        secret_id: PublicId,
    ) -> DomainResult<BTreeMap<String, String>> {
        self.decrypt_version(org_id, secret_id, SecretUse::OrgProvider)
            .await
    }

    pub async fn decrypt_pool_credential(
        &self,
        org_id: PublicId,
        secret_id: PublicId,
    ) -> DomainResult<BTreeMap<String, String>> {
        self.decrypt_version(org_id, secret_id, SecretUse::MachinePool)
            .await
    }

    async fn decrypt_version(
        &self,
        org_id: PublicId,
        secret_id: PublicId,
        usage: SecretUse,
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
        Owner::of(&sec_rec)?;
        let meta: SecretMetadata = decode(&sec_rec)?;
        let allowed = match usage {
            SecretUse::OrgProvider => {
                meta.owner_kind == SecretOwnerKind::Org && meta.kind == SecretKind::Generic
            }
            SecretUse::MachinePool => meta.owner_kind == SecretOwnerKind::Org,
        };
        if !allowed {
            return Err(DomainError::not_found("organization credential not found"));
        }
        self.decrypt_snapshot(meta).await
    }

    /// Use exactly the immutable revision selected by the authorization check.
    /// A concurrent grant revocation followed by rotation must never expose
    /// the new revision through a second metadata lookup.
    async fn decrypt_snapshot(
        &self,
        meta: SecretMetadata,
    ) -> DomainResult<BTreeMap<String, String>> {
        let org_id = meta.org_id;
        let secret_id = meta.id;
        let ver_rec = self
            .deps
            .resources
            .get(
                KIND_SECRET_VERSION,
                &format!("{}:{}", secret_id, meta.current_version_number),
            )
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org_id.encode())
                    && r.project_id == meta.owner_project_id.map(PublicId::encode)
                    && r.parent_id.as_deref() == Some(&secret_id.encode())
            })
            .ok_or_else(|| DomainError::not_found("encrypted secret version not found"))?;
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
        let payload = self.deps.secret_crypto.decrypt_payload(&aad, &envelope)?;
        if meta.kind == SecretKind::OauthTokenSet {
            cobordum_domain::secret::check_access_token_expiry(&payload, self.deps.clock.now())?;
        }
        Ok(payload)
    }

    /// C2: Verifies that `secret_id` is accessible from `(org_id, project_id)`:
    /// ONLY project-owned secrets of `project_id` OR org-owned secrets explicitly granted to `project_id`.
    /// NEVER grants access to another project's secret or any `User`-owned secret!
    pub async fn verify_project_secret_access(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        secret_id: PublicId,
    ) -> DomainResult<SecretMetadata> {
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let sid_s = secret_id.encode();
        let sec = self
            .deps
            .resources
            .get(KIND_SECRET, &sid_s)
            .await?
            .ok_or_else(|| {
                DomainError::not_found("secret not found or not accessible to project")
            })?;
        if sec.org_id.as_deref() != Some(oid_s.as_str()) {
            return Err(DomainError::not_found(
                "secret not found or not accessible to project",
            ));
        }
        Owner::of(&sec)?;
        let meta: SecretMetadata = decode(&sec)?;
        match meta.owner_kind {
            SecretOwnerKind::Project if meta.owner_project_id == Some(project_id) => Ok(meta),
            SecretOwnerKind::Org => {
                let grants = self
                    .deps
                    .resources
                    .list(
                        KIND_SECRET_GRANT,
                        Some(&oid_s),
                        Some(&pid_s),
                        Some(&sid_s),
                        false,
                    )
                    .await?;
                if !grants
                    .iter()
                    .any(|g| grants::grant_target(g) == Some(&sid_s))
                {
                    return Err(DomainError::not_found(
                        "secret not found or not accessible to project",
                    ));
                }
                // Bracket the grant read with the same metadata snapshot.
                // This covers both a newly issued grant after rotation and
                // revocation before rotation. Revision numbers never repeat.
                if self.deps.resources.get(KIND_SECRET, &sid_s).await?.as_ref() != Some(&sec) {
                    return Err(DomainError::conflict(
                        "secret changed while checking project access",
                    ));
                }
                Ok(meta)
            }
            _ => Err(DomainError::not_found(
                "secret not found or not accessible to project",
            )),
        }
    }

    pub async fn decrypt_project_accessible_secret(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        secret_id: PublicId,
    ) -> DomainResult<BTreeMap<String, String>> {
        let meta = self
            .verify_project_secret_access(org_id, project_id, secret_id)
            .await?;
        self.decrypt_snapshot(meta).await
    }

    pub async fn find_project_accessible_secret_by_name(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
    ) -> DomainResult<Option<SecretMetadata>> {
        Self::by_name(self.project_secrets(org_id, project_id).await?, name)
    }

    fn by_name(secrets: Vec<SecretMetadata>, name: &str) -> DomainResult<Option<SecretMetadata>> {
        let mut project_match = None;
        let mut grant_match = None;
        let mut multiple_grants = false;
        for meta in secrets.into_iter().filter(|s| s.name == name) {
            if meta.owner_kind == SecretOwnerKind::Project {
                if project_match.replace(meta).is_some() {
                    return Err(DomainError::conflict("ambiguous project secret name"));
                }
            } else if grant_match.replace(meta).is_some() {
                multiple_grants = true;
            }
        }
        if project_match.is_none() && multiple_grants {
            return Err(DomainError::conflict("ambiguous granted secret name"));
        }
        Ok(project_match.or(grant_match))
    }

    pub async fn list_project_secrets_with_grants(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Vec<SecretMetadata>> {
        ctx.require_project(org_id, project_id, Action::ProjectSecretsList)?;
        self.project_secrets(org_id, project_id).await
    }

    async fn project_secrets(
        &self,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Vec<SecretMetadata>> {
        Ok(self
            .inventory(org_id, project_id, KIND_SECRET, KIND_SECRET_GRANT)
            .await?
            .into_iter()
            .map(|entry| entry.resource)
            .collect())
    }

    /// Resolve within a transaction that owns the org and project locks,
    /// so deletion or revocation cannot slip between validation and save.
    pub(crate) async fn config_secret(
        tx: &mut dyn ResourceWritePort,
        org: PublicId,
        project: PublicId,
        reference: &str,
    ) -> DomainResult<SecretMetadata> {
        let scope = ResourceFilter {
            org_id: Some(&org.encode()),
            ..Default::default()
        };
        let by_id = reference.starts_with("sec_");
        let rows = tx
            .list(
                KIND_SECRET,
                ResourceFilter {
                    id: by_id.then_some(reference),
                    name: (!by_id).then_some(reference),
                    ..scope
                },
            )
            .await?;
        let grants = tx
            .list(
                KIND_SECRET_GRANT,
                ResourceFilter {
                    project_id: Some(&project.encode()),
                    ..scope
                },
            )
            .await?;
        let secrets: Vec<SecretMetadata> = inventory::available(project, rows, grants)
            .into_iter()
            .map(|entry| entry.resource)
            .collect();
        let selected = if by_id {
            secrets.into_iter().find(|s| s.id.encode() == reference)
        } else {
            Self::by_name(secrets, reference)?
        };
        selected.ok_or_else(|| DomainError::not_found("secret not accessible to project"))
    }

    #[deprecated(note = "use list_project_secrets_with_grants")]
    pub async fn get_project_secret_with_grants(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        secret_id: PublicId,
    ) -> DomainResult<SecretMetadata> {
        let secrets = self
            .list_project_secrets_with_grants(ctx, org_id, project_id)
            .await?;
        secrets
            .into_iter()
            .find(|s| s.id == secret_id)
            .ok_or_else(|| DomainError::not_found("secret not found or not granted to project"))
    }

    pub async fn rotate_secret_envelopes(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
    ) -> DomainResult<usize> {
        ctx.require_org(org_id, Action::OrgSecretsManage)?;
        let oid_s = org_id.encode();
        let active_key_id = self.deps.secret_crypto.active_key_id().to_owned();
        let secrets = self
            .deps
            .resources
            .list(KIND_SECRET, Some(&oid_s), None, None, false)
            .await?;
        let mut rotated = 0usize;
        let now = self.deps.clock.now();
        for sec_rec in secrets {
            let Ok(meta) = serde_json::from_value::<SecretMetadata>(sec_rec.payload) else {
                continue;
            };
            let ver_key = format!("{}:{}", meta.id.encode(), meta.current_version_number);
            let Some(mut ver_rec) = self
                .deps
                .resources
                .get(KIND_SECRET_VERSION, &ver_key)
                .await?
            else {
                continue;
            };
            let envelope: EncryptedSecretEnvelope = serde_json::from_value(ver_rec.payload.clone())
                .map_err(|e| DomainError::internal(e.to_string()))?;
            if envelope.key_id == active_key_id {
                continue;
            }
            let version_id = ver_rec.name.clone().unwrap_or_default();
            let aad = SecretEnvelopeAad {
                schema_version: 1,
                org_id: oid_s.clone(),
                secret_id: meta.id.encode(),
                version_id,
                version_number: meta.current_version_number,
                kind: meta.kind,
                payload_keys: meta.payload_keys.clone(),
            };
            let rewrapped = self.deps.secret_crypto.rewrap_envelope(&aad, &envelope)?;
            let prior = ver_rec.clone();
            ver_rec.payload = serde_json::to_value(&rewrapped)
                .map_err(|e| DomainError::internal(e.to_string()))?;
            ver_rec.updated_at = now;
            if self
                .deps
                .resources
                .compare_and_write(vec![(Some(prior), ver_rec)])
                .await?
            {
                rotated += 1;
            }
        }
        let _ = self
            .audit
            .record(
                Some(org_id),
                None,
                Some(ctx.principal_id),
                AuditCategory::Secret,
                "secret.envelopes_rotated",
                Some(oid_s),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"rotated_count": rotated, "active_key_id": active_key_id}),
            )
            .await;
        Ok(rotated)
    }
}
