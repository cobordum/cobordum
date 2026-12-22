use super::*;
mod archive;
use archive::SkillRevision;

/// Read under the ownership lock so a concurrent create cannot slip between
/// the absence check and insertion. Never select an arbitrary legacy duplicate.
async fn matching_skill(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    owner: Owner,
    name: &str,
    reject_granted: Option<&BTreeSet<String>>,
) -> DomainResult<Option<StoredResource>> {
    let rows = tx
        .list(
            KIND_SKILL,
            ResourceFilter {
                org_id: Some(&org.encode()),
                name: Some(name),
                ..Default::default()
            },
        )
        .await?;
    let mut matched = None;
    for row in rows {
        if reject_granted.is_some_and(|ids| ids.contains(&row.id)) {
            return Err(DomainError::conflict(format!(
                "Open Factory skill '{name}' conflicts with a granted skill"
            )));
        }
        if Owner::of(&row)? == owner && matched.replace(row).is_some() {
            return Err(DomainError::conflict(format!(
                "ambiguous skill name '{name}'"
            )));
        }
    }
    Ok(matched)
}

impl SecretSkillMemoryService {
    pub async fn create_or_update_skill(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        owner_kind: SecretOwnerKind,
        owner_project: Option<PublicId>,
        skill_md: &str,
        archive: Bytes,
    ) -> DomainResult<Skill> {
        let revision = if archive.as_ref() == skill_md.as_bytes() {
            SkillRevision::markdown(skill_md)?
        } else {
            let revision = SkillRevision::from_archive(archive, None).await?;
            if revision.skill_md != skill_md {
                return Err(DomainError::validation("archive does not match SKILL.md"));
            }
            revision
        };
        self.save_by_name(ctx, org, owner_kind, owner_project, revision)
            .await
    }

    pub async fn upload_skill(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        owner_kind: SecretOwnerKind,
        owner_project: Option<PublicId>,
        archive: Bytes,
    ) -> DomainResult<Skill> {
        let revision = SkillRevision::from_archive(archive, None).await?;
        self.save_by_name(ctx, org, owner_kind, owner_project, revision)
            .await
    }

    async fn save_by_name(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        owner_kind: SecretOwnerKind,
        owner_project: Option<PublicId>,
        revision: SkillRevision,
    ) -> DomainResult<Skill> {
        let owner = Owner::new(ctx, owner_kind, owner_project)?;
        let mut tx = self.owner_write(ctx, org, owner, KIND_SKILL).await?;
        let prior = matching_skill(&mut *tx, org, owner, &revision.name, None).await?;
        let skill = self
            .save_skill(&mut *tx, org, owner, prior, revision)
            .await?;
        tx.commit().await?;
        Ok(skill)
    }

    /// The ID in the update URL must still be live when a revision is saved.
    pub async fn update_skill(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        skill_md: &str,
    ) -> DomainResult<Skill> {
        let revision = SkillRevision::markdown(skill_md)?;
        self.update_revision(ctx, org, id, revision, true).await
    }

    pub async fn replace_skill_archive(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        archive: Bytes,
    ) -> DomainResult<Skill> {
        let revision = SkillRevision::from_archive(archive, None).await?;
        self.update_revision(ctx, org, id, revision, false).await
    }

    async fn update_revision(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        id: PublicId,
        mut revision: SkillRevision,
        keep_files: bool,
    ) -> DomainResult<Skill> {
        let (mut tx, prior) = self.lock_owned(ctx, org, KIND_SKILL, id).await?;
        let owner = Owner::of(&prior)?;
        if keep_files {
            // Derive the new package from the locked head, even if a concurrent
            // archive upload completed while we were waiting for this lock.
            let previous: Skill = decode(&prior)?;
            let bytes = tx
                .read_skill_archive(id, previous.current_revision_id, &previous.archive_digest)
                .await?;
            if previous.skill_md.as_deref().map(str::as_bytes) != Some(bytes.as_ref()) {
                revision = SkillRevision::from_archive(bytes, Some(revision.skill_md)).await?;
            }
        }
        let skill = self
            .save_skill(&mut *tx, org, owner, Some(prior), revision)
            .await?;
        tx.commit().await?;
        Ok(skill)
    }

    async fn save_skill(
        &self,
        tx: &mut dyn ResourceWritePort,
        org_id: PublicId,
        owner: Owner,
        prior: Option<StoredResource>,
        revision: SkillRevision,
    ) -> DomainResult<Skill> {
        let now = self.deps.clock.now();
        let (id, number, created_at) = if let Some(ref row) = prior {
            let previous: Skill = decode(row)?;
            if previous.name != revision.name {
                return Err(DomainError::validation(
                    "SKILL.md frontmatter name does not match existing skill name",
                ));
            }
            let number = previous
                .current_revision_number
                .checked_add(1)
                .filter(|&v| v > 1)
                .ok_or_else(|| {
                    DomainError::conflict("invalid or exhausted skill revision number")
                })?;
            (previous.id, number, previous.created_at)
        } else {
            (PublicId::new(IdKind::Skill), 1, now)
        };
        let rev_id = PublicId::new(IdKind::SkillRevision);
        let digest = tx
            .insert_skill_archive(id, rev_id, revision.archive, now)
            .await?;
        let skill = Skill {
            id,
            org_id,
            name: revision.name,
            description: revision.description,
            owner_kind: owner.kind,
            owner_project_id: owner.project,
            owner_user_id: owner.user,
            current_revision_id: rev_id,
            current_revision_number: number,
            archive_digest: digest,
            skill_md: Some(revision.skill_md),
            files: revision.files,
            created_at,
            updated_at: now,
        };
        let row = StoredResource {
            id: id.encode(),
            org_id: Some(org_id.encode()),
            project_id: owner.project.map(PublicId::encode),
            parent_id: Some(org_id.encode()),
            kind: KIND_SKILL.to_owned(),
            name: Some(skill.name.clone()),
            state: Some("active".to_owned()),
            payload: encode(&skill)?,
            created_at,
            updated_at: now,
            deleted_at: None,
        };
        if let Some(previous) = prior {
            tx.replace(&previous, &row).await?;
        } else {
            tx.insert(&row).await?;
        }
        Ok(skill)
    }

    /// Re-running an identical factory, including concurrently, does not bump
    /// revisions. Publish the entire workspace and skills in one transaction
    /// so a conflicting skill cannot leave a partial workspace.
    pub(crate) async fn provision_factory_assets(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        workspace: &str,
        description: &str,
        skills: &BTreeMap<String, String>,
    ) -> DomainResult<()> {
        let mut revisions = Vec::with_capacity(skills.len());
        for (name, md) in skills {
            let revision = SkillRevision::markdown(md)?;
            if name != &revision.name {
                return Err(DomainError::validation("Open Factory skill name mismatch"));
            }
            revisions.push(revision);
        }
        let owner = Owner::new(ctx, SecretOwnerKind::Project, Some(project))?;
        let (mut tx, _) = self
            .auth
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let grants = tx
            .list(
                KIND_SKILL_GRANT,
                ResourceFilter {
                    org_id: Some(&org.encode()),
                    project_id: Some(&project.encode()),
                    ..Default::default()
                },
            )
            .await?;
        let granted = granted_ids(grants);
        for revision in revisions {
            if let Some(row) =
                matching_skill(&mut *tx, org, owner, &revision.name, Some(&granted)).await?
            {
                let skill: Skill = decode(&row)?;
                if skill.skill_md.as_deref() != Some(&revision.skill_md)
                    || skill.archive_digest
                        != cobordum_domain::memory::content_digest(&revision.archive)
                {
                    return Err(DomainError::conflict(format!(
                        "Open Factory skill '{}' conflicts with an existing project skill",
                        revision.name
                    )));
                }
                continue;
            }
            self.save_skill(&mut *tx, org, owner, None, revision)
                .await?;
        }
        let store = self
            .provision_memory_store(
                &mut *tx,
                org,
                project,
                workspace,
                description,
                MemoryStoreAccess::ReadWrite,
                true,
            )
            .await?;
        // The name was chosen during preflight. Recheck under the project
        // lock before committing skills or attaching any worker.
        if store.description != description {
            return Err(DomainError::conflict(
                "Open Factory workspace conflicts with an existing memory store",
            ));
        }
        tx.commit().await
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

    pub fn verify_skill_download_token(
        &self,
        skill_id: PublicId,
        revision_id: PublicId,
        machine_id: PublicId,
        token_hex: &str,
        expires_at: i64,
    ) -> DomainResult<()> {
        if self.deps.clock.now().timestamp() >= expires_at {
            return Err(DomainError::unauthorized("skill download token expired"));
        }
        let provided = hex::decode(token_hex)
            .map_err(|_| DomainError::unauthorized("invalid skill download token encoding"))?;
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
        let expected = mac.finalize().into_bytes();
        if provided.len() != expected.len() || !bool::from(provided.ct_eq(expected.as_slice())) {
            return Err(DomainError::unauthorized(
                "invalid skill download token signature",
            ));
        }
        Ok(())
    }

    pub async fn list_project_skills_with_grants_internal(
        &self,
        org_id: PublicId,
        project_id: PublicId,
    ) -> DomainResult<Vec<Skill>> {
        Ok(self
            .inventory(org_id, project_id, KIND_SKILL, KIND_SKILL_GRANT)
            .await?
            .into_iter()
            .map(|entry| entry.resource)
            .collect())
    }
}
