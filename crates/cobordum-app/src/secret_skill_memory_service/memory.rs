use super::*;

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStorePatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub agent_access: Option<MemoryStoreAccess>,
}

fn check_description(text: &str) -> DomainResult<()> {
    if text.chars().count() > 1024 {
        return Err(DomainError::validation(
            "memory store description exceeds 1024 characters",
        ));
    }
    Ok(())
}

fn decode_store(row: &StoredResource) -> DomainResult<MemoryStore> {
    let store: MemoryStore = decode(row)?;
    if store.id.kind() != IdKind::MemoryStore
        || store.id.encode() != row.id
        || row.name.as_deref() != Some(&store.name)
        || row.org_id.as_deref() != Some(&store.org_id.encode())
        || row.project_id.as_deref() != Some(&store.project_id.encode())
    {
        return Err(DomainError::internal("inconsistent memory store identity"));
    }
    Ok(store)
}

async fn lock_memory_store(
    tx: &mut dyn ResourceWritePort,
    org_id: PublicId,
    project_id: PublicId,
    store_id: PublicId,
) -> DomainResult<StoredResource> {
    tx.lock(KIND_MEMORY_STORE, &store_id.encode())
        .await?
        .filter(|rec| {
            rec.org_id.as_deref() == Some(&org_id.encode())
                && rec.project_id.as_deref() == Some(&project_id.encode())
        })
        .ok_or_else(|| DomainError::not_found("memory store not found in project"))
}

/// The caller holds the project lock. This includes the case where the
/// requested name is currently unused and there is no store row to lock.
async fn store_with_name(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    name: &str,
) -> DomainResult<Option<StoredResource>> {
    let mut rows = tx
        .list(
            KIND_MEMORY_STORE,
            ResourceFilter {
                org_id: Some(&org.encode()),
                project_id: Some(&project.encode()),
                name: Some(name),
                ..Default::default()
            },
        )
        .await?;
    if rows.len() > 1 {
        return Err(DomainError::conflict("ambiguous memory store name"));
    }
    Ok(rows.pop())
}

impl SecretSkillMemoryService {
    pub async fn create_memory_store(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        description: &str,
        agent_access: MemoryStoreAccess,
    ) -> DomainResult<MemoryStore> {
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        let store = self
            .provision_memory_store(
                &mut *tx,
                org_id,
                project_id,
                name,
                description,
                agent_access,
                false,
            )
            .await?;
        tx.commit().await?;
        Ok(store)
    }

    /// Reuse an existing workspace without resetting its files or widening
    /// read-only agent access. Explicit API creation still reports conflicts.
    pub(crate) async fn ensure_memory_store(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        description: &str,
        agent_access: MemoryStoreAccess,
    ) -> DomainResult<MemoryStore> {
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        let store = self
            .provision_memory_store(
                &mut *tx,
                org_id,
                project_id,
                name,
                description,
                agent_access,
                true,
            )
            .await?;
        tx.commit().await?;
        Ok(store)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn provision_memory_store(
        &self,
        tx: &mut dyn ResourceWritePort,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        description: &str,
        agent_access: MemoryStoreAccess,
        reuse: bool,
    ) -> DomainResult<MemoryStore> {
        validate_memory_store_name(name)?;
        check_description(description)?;
        if let Some(row) = store_with_name(tx, org_id, project_id, name).await? {
            if !reuse {
                return Err(DomainError::conflict(format!(
                    "memory store '{name}' already exists in project"
                )));
            }
            return decode_store(&row);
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
        tx.insert(&StoredResource {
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

    pub async fn patch_memory_store(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        patch: MemoryStorePatch,
    ) -> DomainResult<MemoryStore> {
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let prior = lock_memory_store(&mut *tx, org, project, id).await?;
        let mut next = prior.clone();
        let mut store = decode_store(&prior)?;
        if let Some(name) = patch.name {
            validate_memory_store_name(&name)?;
            if store_with_name(&mut *tx, org, project, &name)
                .await?
                .is_some_and(|r| r.id != prior.id)
            {
                return Err(DomainError::conflict(format!(
                    "memory store '{name}' already exists in project"
                )));
            }
            next.name = Some(name.clone());
            store.name = name;
        }
        if let Some(description) = patch.description {
            check_description(&description)?;
            store.description = description;
        }
        if let Some(access) = patch.agent_access {
            store.agent_access = access;
        }
        store.updated_at = store.updated_at.max(self.deps.clock.now());
        next.payload =
            serde_json::to_value(&store).map_err(|e| DomainError::internal(e.to_string()))?;
        next.updated_at = store.updated_at;
        tx.replace(&prior, &next).await?;
        tx.commit().await?;
        Ok(store)
    }

    pub async fn list_memory_stores(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: Option<PublicId>,
    ) -> DomainResult<Vec<MemoryStore>> {
        match project {
            Some(id) => ctx.require_project(org, id, Action::ProjectRead)?,
            None => ctx.require_org(org, Action::OrgRead)?,
        }
        self.deps
            .resources
            .list(
                KIND_MEMORY_STORE,
                Some(&org.encode()),
                project.map(|id| id.encode()).as_deref(),
                None,
                false,
            )
            .await?
            .iter()
            .map(decode_store)
            .filter(|s| {
                s.as_ref().map_or(true, |s| {
                    ctx.can_project(org, s.project_id, Action::ProjectRead)
                })
            })
            .collect()
    }

    pub async fn get_memory_store(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        store: PublicId,
    ) -> DomainResult<MemoryStore> {
        ctx.require_project(org, project, Action::ProjectRead)?;
        let rec = self
            .deps
            .resources
            .get(KIND_MEMORY_STORE, &store.encode())
            .await?
            .filter(|row| {
                row.org_id.as_deref() == Some(&org.encode())
                    && row.project_id.as_deref() == Some(&project.encode())
            })
            .ok_or_else(|| DomainError::not_found("memory store not found"))?;
        decode_store(&rec)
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
        decode_store(&rec).map(Some)
    }

    /// Serialize a file mutation with concurrent role changes or store removal.
    async fn file_transaction(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        store: PublicId,
    ) -> DomainResult<Box<dyn ResourceWritePort>> {
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        lock_memory_store(&mut *tx, org, project, store).await?;
        Ok(tx)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn write_project_file(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        store: PublicId,
        path: &str,
        content: Bytes,
        expected_digest: Option<&str>,
    ) -> DomainResult<(String, String)> {
        let path = validate_memory_path(path)?;
        let mut tx = self.file_transaction(ctx, org, project, store).await?;
        let digest = tx
            .stage_memory_file(
                store,
                &path,
                MemoryFileWrite {
                    content,
                    expected_digest,
                    force: false,
                    append: false,
                    agent_mount: None,
                },
                self.deps.clock.now(),
            )
            .await?;
        tx.commit().await?;
        Ok((path, digest))
    }

    pub async fn delete_project_file(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        store: PublicId,
        path: &str,
        expected_digest: Option<&str>,
    ) -> DomainResult<()> {
        let path = validate_memory_path(path)?;
        let mut tx = self.file_transaction(ctx, org, project, store).await?;
        tx.stage_memory_delete(store, &path, expected_digest, self.deps.clock.now())
            .await?;
        tx.commit().await
    }

    pub async fn write_memory_file_cas(
        &self,
        store_id: PublicId,
        raw_path: &str,
        content: Bytes,
        expected_digest: Option<&str>,
        force: bool,
    ) -> DomainResult<(String, String)> {
        self.write_file(
            store_id,
            raw_path,
            MemoryFileWrite {
                content,
                expected_digest,
                force,
                append: false,
                agent_mount: None,
            },
        )
        .await
    }

    pub(crate) async fn write_file(
        &self,
        store_id: PublicId,
        raw_path: &str,
        write: MemoryFileWrite<'_>,
    ) -> DomainResult<(String, String)> {
        let path = validate_memory_path(raw_path)?;
        let digest = self
            .deps
            .memory_files
            .write_file_cas(store_id, &path, write, self.deps.clock.now())
            .await?;
        Ok((path, digest))
    }

    pub async fn delete_memory_store(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        store_id: PublicId,
    ) -> DomainResult<usize> {
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        let rec = lock_memory_store(&mut *tx, org_id, project_id, store_id).await?;
        let purged = tx.remove_memory_store(&rec, self.deps.clock.now()).await?;
        let entry = self.audit.succeeded(
            Some(org_id),
            Some(project_id),
            Some(ctx.principal_id),
            AuditCategory::System,
            "memory_store.deleted",
            Some(store_id.encode()),
            serde_json::json!({"purged_files": purged}),
        );
        self.audit.commit_with_audit(tx, vec![entry]).await?;
        Ok(purged)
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

    #[deprecated(note = "use delete_project_file, which checks the caller")]
    pub async fn delete_memory_file_cas(
        &self,
        store_id: PublicId,
        raw_path: &str,
        expected_digest: Option<&str>,
    ) -> DomainResult<()> {
        let path = validate_memory_path(raw_path)?;
        self.deps
            .memory_files
            .delete_file_cas(store_id, &path, expected_digest, self.deps.clock.now())
            .await
    }

    /// `within` limits the search to one file or directory.
    /// In-process Rust regex search over virtual memory store (eliminates `rg` + `chroot-sandbox` + RWX PVC!).
    pub async fn search_memory_store(
        &self,
        store_id: PublicId,
        within: Option<&str>,
        pattern: &str,
        case_insensitive: bool,
        first_line: usize,
        limit: usize,
    ) -> DomainResult<Vec<serde_json::Value>> {
        let re_str = if case_insensitive {
            format!("(?i){pattern}")
        } else {
            pattern.to_owned()
        };
        let re = Regex::new(&re_str)
            .map_err(|e| DomainError::validation(format!("invalid search regex: {e}")))?;
        let files = self.deps.memory_files.list_files(store_id, within).await?;
        let mut matches = Vec::new();
        for (path, _, _, _) in files {
            // The listing matches a prefix, which can end inside a name.
            if let Some(rest) = within.and_then(|within| path.strip_prefix(within))
                && !(rest.is_empty() || rest.starts_with('/'))
            {
                continue;
            }
            if let Some((bytes, _)) = self.deps.memory_files.read_file(store_id, &path).await? {
                let text = String::from_utf8_lossy(&bytes);
                for (line_idx, line) in text.lines().enumerate() {
                    if line_idx + 1 >= first_line && re.is_match(line) {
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
