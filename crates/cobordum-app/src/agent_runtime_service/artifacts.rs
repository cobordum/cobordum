//! Immutable bytes and metadata share the transaction that publishes their
//! reference. A failed tool claim or process update leaves neither behind.
use super::*;
use cobordum_domain::memory::content_digest;
use cobordum_ports::storage::ResourceWritePort;

pub const KIND_DAEMON_PROCESS_ARTIFACT: &str = "daemon_process_artifact";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: PublicId,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub agent_id: PublicId,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub digest: String,
    pub size_bytes: usize,
    /// Reading the artifact passes this on to the reader. Older artifacts did
    /// not record it.
    #[serde(default = "unrecorded_taint")]
    pub taint: TaintLevel,
    pub created_at: DateTime<Utc>,
}

fn unrecorded_taint() -> TaintLevel {
    TaintLevel::Untrusted
}

/// Results of these tools always contain content from outside.
pub(super) fn source_taint(tool: &str) -> TaintLevel {
    match capability_for_tool(tool) {
        Capability::WebRead | Capability::McpCall | Capability::IntegrationRead => {
            TaintLevel::Untrusted
        }
        _ => TaintLevel::Trusted,
    }
}

fn missing() -> DomainError {
    DomainError::not_found("artifact not found")
}

pub(super) fn metadata(
    row: &StoredResource,
    org: PublicId,
    project: PublicId,
    agent: Option<PublicId>,
) -> DomainResult<ArtifactRecord> {
    let art: ArtifactRecord = configuration::decode(row)?;
    if row.kind != KIND_ARTIFACT
        || art.id.kind() != IdKind::Artifact
        || art.agent_id.kind() != IdKind::Agent
        || !configuration::in_project(row, org, project)
        || row.parent_id.as_deref() != Some(&art.agent_id.encode())
        || agent.is_some_and(|id| id != art.agent_id)
    {
        return Err(missing());
    }
    Ok(art)
}

async fn lock_owner(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    id: PublicId,
) -> DomainResult<AgentRecord> {
    let row = tx
        .lock(KIND_AGENT, &id.encode())
        .await?
        .filter(|r| configuration::in_project(r, org, project))
        .ok_or_else(|| DomainError::not_found("agent not found in project"))?;
    let agent: AgentRecord = configuration::decode(&row)?;
    if agent.id != id || agent.state != AgentState::Active {
        return Err(DomainError::conflict("artifact owner is inactive"));
    }
    Ok(agent)
}

impl AgentRuntimeService {
    /// Stage the artifact under the caller's existing agent lock. The caller
    /// publishes the reference and commits the same transaction.
    pub(super) async fn stage_artifact(
        &self,
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
        content_type: &str,
        filename: Option<String>,
        bytes: Bytes,
    ) -> DomainResult<ArtifactRecord> {
        self.stage_artifact_with_id(
            tx,
            agent,
            PublicId::new(IdKind::Artifact),
            content_type,
            filename,
            bytes,
            TaintLevel::Trusted,
        )
        .await
    }

    /// The caller reserves a fresh ID before creating a preview or signing a
    /// receipt. The immutable blob and metadata inserts reject any collision.
    /// The content is at least as tainted as the agent that produced it.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn stage_artifact_with_id(
        &self,
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
        id: PublicId,
        content_type: &str,
        filename: Option<String>,
        bytes: Bytes,
        taint: TaintLevel,
    ) -> DomainResult<ArtifactRecord> {
        if id.kind() != IdKind::Artifact {
            return Err(DomainError::validation("invalid artifact identity"));
        }
        if content_type.trim().is_empty() || !content_type.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err(DomainError::validation("invalid artifact content type"));
        }
        let size_bytes = bytes.len();
        let now = self.deps.clock.now();
        let digest = tx.insert_artifact_content(id, bytes, now).await?;
        let art = ArtifactRecord {
            id,
            org_id: agent.org_id,
            project_id: agent.project_id,
            agent_id: agent.id,
            content_type: content_type.to_owned(),
            filename,
            digest,
            size_bytes,
            taint: agent.taint_level.join(taint),
            created_at: now,
        };
        tx.insert(&StoredResource {
            id: id.encode(),
            org_id: Some(agent.org_id.encode()),
            project_id: Some(agent.project_id.encode()),
            parent_id: Some(agent.id.encode()),
            kind: KIND_ARTIFACT.to_owned(),
            name: art.filename.clone(),
            state: Some("active".to_owned()),
            payload: configuration::encode(&art)?,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;
        Ok(art)
    }

    pub async fn store_artifact(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        content_type: &str,
        filename: Option<String>,
        bytes: Bytes,
    ) -> DomainResult<ArtifactRecord> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let owner = lock_owner(&mut *tx, org_id, project_id, agent_id).await?;
        let art = self
            .stage_artifact(&mut *tx, &owner, content_type, filename, bytes)
            .await?;
        tx.commit().await?;
        Ok(art)
    }

    pub async fn store_process_artifact(
        &self,
        process: &ProcessRecord,
        content_type: &str,
        filename: String,
        bytes: Bytes,
    ) -> DomainResult<ArtifactRecord> {
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let agent = lock_owner(
            &mut *tx,
            process.org_id,
            process.project_id,
            process.agent_id,
        )
        .await?;
        let pid = process.id.encode();
        let row = tx
            .lock(KIND_PROCESS, &pid)
            .await?
            .filter(|r| configuration::in_project(r, agent.org_id, agent.project_id))
            .ok_or_else(|| DomainError::not_found("process not found"))?;
        let live: ProcessRecord = configuration::decode(&row)?;
        if live.agent_id != agent.id
            || live.machine_id != process.machine_id
            || live.id != process.id
        {
            return Err(DomainError::conflict("process ownership changed"));
        }
        let prior = tx.lock(KIND_DAEMON_PROCESS_ARTIFACT, &pid).await?;
        let art = self
            .stage_artifact_with_id(
                &mut *tx,
                &agent,
                PublicId::new(IdKind::Artifact),
                content_type,
                Some(filename),
                bytes,
                // Like the output of the process that wrote the file.
                TaintLevel::Untrusted,
            )
            .await?;
        let next = StoredResource {
            id: pid,
            org_id: row.org_id,
            project_id: row.project_id,
            parent_id: Some(live.machine_id.encode()),
            kind: KIND_DAEMON_PROCESS_ARTIFACT.to_owned(),
            name: Some(art.id.encode()),
            state: Some("active".to_owned()),
            payload: serde_json::json!({
                "process_id": live.id, "artifact_id": art.id,
                "content_type": art.content_type, "digest": art.digest,
            }),
            created_at: prior.as_ref().map_or(art.created_at, |r| r.created_at),
            updated_at: art.created_at,
            deleted_at: None,
        };
        if let Some(prior) = prior {
            if prior.org_id != next.org_id
                || prior.project_id != next.project_id
                || prior.parent_id != next.parent_id
            {
                return Err(DomainError::conflict("artifact mapping ownership changed"));
            }
            tx.replace(&prior, &next).await?;
        } else {
            tx.insert(&next).await?;
        }
        tx.commit().await?;
        Ok(art)
    }

    pub async fn get_artifact(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        id: PublicId,
    ) -> DomainResult<ArtifactRecord> {
        self.project_artifact(org, project, Some(agent), id).await
    }

    pub(super) async fn project_artifact(
        &self,
        org: PublicId,
        project: PublicId,
        agent: Option<PublicId>,
        id: PublicId,
    ) -> DomainResult<ArtifactRecord> {
        let row = self
            .deps
            .resources
            .get(KIND_ARTIFACT, &id.encode())
            .await?
            .ok_or_else(missing)?;
        metadata(&row, org, project, agent)
    }

    pub async fn artifact_content(&self, art: &ArtifactRecord) -> DomainResult<Bytes> {
        let (bytes, digest) = self
            .deps
            .blobs
            .get_blob(&format!("artifacts/{}", art.id))
            .await?
            .ok_or_else(missing)?;
        if bytes.len() != art.size_bytes
            || digest != art.digest
            || content_digest(&bytes) != art.digest
        {
            return Err(DomainError::conflict(
                "artifact content does not match metadata",
            ));
        }
        Ok(bytes)
    }
}
