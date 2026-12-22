//! Transactional resource operations for checks that span multiple kinds,
//! e.g. organization membership, pending invitations and project grants.
use super::row_to_resource;
use super::transactions::{WriteTx, db_error};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cobordum_domain::audit::AuditRecordInput;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::AgentEvent;
use cobordum_domain::public_id::PublicId;
use cobordum_ports::storage::{
    BacklogEdit, MemoryFileWrite, ResourceFilter, ResourceWritePort, RuntimeLeaseStatus,
    StoredResource,
};

fn conflict() -> DomainError {
    DomainError::conflict("resource changed during validation")
}

#[async_trait]
impl ResourceWritePort for WriteTx {
    async fn lock(&mut self, kind: &str, id: &str) -> DomainResult<Option<StoredResource>> {
        self.get_for_update(kind, id).await
    }

    async fn lock_runtime_lease(
        &mut self,
        agent_id: PublicId,
        lock_id: uuid::Uuid,
    ) -> DomainResult<RuntimeLeaseStatus> {
        use super::transactions::on_connection;

        // SQLite already holds the writer lock. Lock the exact generation
        // on PostgreSQL so takeover and cancellation serialize with commit.
        let query = match self {
            Self::Sqlite(_) => {
                "SELECT lease_expires_at, cancel_requested_at
                 FROM agent_runtime_locks WHERE agent_id = $1 AND lock_id = $2"
            }
            Self::Postgres(_) => {
                "SELECT lease_expires_at, cancel_requested_at
                 FROM agent_runtime_locks WHERE agent_id = $1 AND lock_id = $2 FOR UPDATE"
            }
        };
        let row: Option<(String, Option<String>)> =
            on_connection!(self, |conn| sqlx::query_as(query)
                .bind(agent_id.encode())
                .bind(lock_id.to_string())
                .fetch_optional(conn)
                .await
                .map_err(db_error)?);
        super::lease_status(row)
    }

    async fn list(
        &mut self,
        kind: &str,
        filter: ResourceFilter<'_>,
    ) -> DomainResult<Vec<StoredResource>> {
        let (sql, values) = super::selection::select((&*self).into(), kind, filter, false, "id");
        super::transactions::on_connection!(self, |conn| {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
            for value in values {
                query = query.bind(value);
            }
            query
                .fetch_all(conn)
                .await
                .map_err(db_error)?
                .iter()
                .map(row_to_resource)
                .collect()
        })
    }

    async fn usage_since(
        &mut self,
        org: PublicId,
        since: Option<DateTime<Utc>>,
    ) -> DomainResult<Vec<StoredResource>> {
        super::transactions::on_connection!(self, |conn| sqlx::query(super::USAGE_SINCE)
            .bind(org.encode())
            .bind(since.map(super::fmt_ts).unwrap_or_default())
            .fetch_all(conn)
            .await
            .map_err(db_error)?
            .iter()
            .map(row_to_resource)
            .collect())
    }

    async fn actors_by_external_id(
        &mut self,
        org: PublicId,
        project: PublicId,
        external_id: &str,
    ) -> DomainResult<Vec<StoredResource>> {
        let (sql, value) = match self {
            Self::Sqlite(_) => (actor_lookup!(sqlite), external_id.to_owned()),
            Self::Postgres(_) => (actor_lookup!(postgres), super::projected_text(external_id)?),
        };
        super::transactions::on_connection!(self, |conn| sqlx::query(sql)
            .bind(org.encode())
            .bind(project.encode())
            .bind(value)
            .fetch_all(conn)
            .await
            .map_err(db_error)?
            .iter()
            .map(row_to_resource)
            .collect())
    }

    async fn continuation_calls(
        &mut self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        turn: PublicId,
    ) -> DomainResult<Vec<StoredResource>> {
        // Disjoint branches let each backend use both the pending index
        // and the issuing turn index without touching other closed batches.
        macro_rules! scope {
            ($turn:expr) => {
                concat!(
                    "SELECT * FROM resources WHERE kind='tool_call'
                     AND COALESCE(state,'')<>'completed' AND deleted_at IS NULL
                     AND org_id=$1 AND project_id=$2 AND parent_id=$3
                     UNION ALL
                     SELECT * FROM resources WHERE kind='tool_call'
                     AND state='completed' AND deleted_at IS NULL
                     AND org_id=$1 AND project_id=$2 AND parent_id=$3
                     AND ",
                    $turn,
                    "=$4 ORDER BY id"
                )
            };
        }
        let sql = match self {
            Self::Sqlite(_) => scope!("json_extract(payload,'$.turn_id')"),
            Self::Postgres(_) => scope!(pg_json!("->>'turn_id'")),
        };
        super::transactions::on_connection!(self, |conn| sqlx::query(sql)
            .bind(org.encode())
            .bind(project.encode())
            .bind(agent.encode())
            .bind(turn.encode())
            .fetch_all(conn)
            .await
            .map_err(db_error)?
            .iter()
            .map(row_to_resource)
            .collect())
    }

    async fn insert(&mut self, row: &StoredResource) -> DomainResult<()> {
        if !self.replace_if_unchanged(None, row).await? {
            return Err(conflict());
        }
        Ok(())
    }

    async fn insert_unique_name(&mut self, row: &StoredResource) -> DomainResult<()> {
        let name = row
            .name
            .as_deref()
            .ok_or_else(|| DomainError::validation("missing resource name"))?;
        // SQLite already has the writer lock. PostgreSQL must serialize even
        // when there is no existing row for this name to lock.
        if let Self::Postgres(tx) = self {
            sqlx::query("SELECT pg_advisory_xact_lock(739182648, hashtext($1))")
                .bind(format!("{}:{name}", row.kind))
                .execute(&mut **tx)
                .await
                .map_err(db_error)?;
        }
        let filter = ResourceFilter {
            name: Some(name),
            ..Default::default()
        };
        if !self.list(&row.kind, filter).await?.is_empty() {
            return Err(DomainError::conflict(
                "resource with this name already exists",
            ));
        }
        self.insert(row).await
    }

    async fn insert_binding(&mut self, row: &StoredResource) -> DomainResult<()> {
        if row.org_id.is_none() || row.parent_id.is_none() || row.deleted_at.is_some() {
            return Err(DomainError::validation("invalid relationship scope"));
        }
        // Never overwrite another live binding or transfer a tombstone between
        // principals. Failure of the insert rolls back tombstone removal.
        const PRUNE: &str = "DELETE FROM resources WHERE kind = $1 AND id = $2
            AND org_id = $3 AND project_id IS NOT DISTINCT FROM $4
            AND parent_id = $5 AND deleted_at IS NOT NULL";
        macro_rules! query {
            () => {
                sqlx::query(PRUNE)
                    .bind(&row.kind)
                    .bind(&row.id)
                    .bind(&row.org_id)
                    .bind(&row.project_id)
                    .bind(&row.parent_id)
            };
        }
        match self {
            Self::Sqlite(tx) => {
                query!().execute(&mut **tx).await.map_err(db_error)?;
            }
            Self::Postgres(tx) => {
                query!().execute(&mut **tx).await.map_err(db_error)?;
            }
        }
        self.insert(row).await
    }

    async fn replace(&mut self, prior: &StoredResource, next: &StoredResource) -> DomainResult<()> {
        if !self.replace_if_unchanged(Some(prior), next).await? {
            return Err(conflict());
        }
        Ok(())
    }

    async fn remove(&mut self, prior: &StoredResource, now: DateTime<Utc>) -> DomainResult<()> {
        if !self.replace_if_unchanged(Some(prior), prior).await?
            || !self.mark_deleted(prior, now).await?
        {
            return Err(conflict());
        }
        Ok(())
    }

    async fn insert_skill_archive(
        &mut self,
        skill: PublicId,
        revision: PublicId,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String> {
        self.insert_archive(skill, revision, content, created_at)
            .await
    }

    async fn insert_artifact_content(
        &mut self,
        artifact: PublicId,
        content: Bytes,
        created_at: DateTime<Utc>,
    ) -> DomainResult<String> {
        self.insert_artifact(artifact, content, created_at).await
    }

    async fn read_skill_archive(
        &mut self,
        skill: PublicId,
        revision: PublicId,
        expected_digest: &str,
    ) -> DomainResult<Bytes> {
        self.read_archive(skill, revision, expected_digest).await
    }

    async fn erase_secret_or_skill(&mut self, prior: &StoredResource) -> DomainResult<()> {
        self.erase_owned(prior).await
    }

    async fn remove_memory_store(
        &mut self,
        prior: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        self.delete_store(prior, now).await
    }

    async fn stage_memory_file(
        &mut self,
        store_id: PublicId,
        path: &str,
        write: MemoryFileWrite<'_>,
        now: DateTime<Utc>,
    ) -> DomainResult<String> {
        self.write_memory_file(store_id, path, write, now).await
    }

    async fn stage_memory_delete(
        &mut self,
        store_id: PublicId,
        path: &str,
        expected_digest: Option<&str>,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        self.delete_memory_file(store_id, path, expected_digest, now)
            .await
    }

    async fn stage_audit(&mut self, input: AuditRecordInput) -> DomainResult<()> {
        self.append_audit(input).await.map(|_| ())
    }

    async fn append_sequenced_event(&mut self, event: &mut AgentEvent) -> DomainResult<()> {
        self.append_event(event, true).await.map(|_| ())
    }

    async fn has_pending_agent_work(
        &mut self,
        agent: PublicId,
        now: DateTime<Utc>,
    ) -> DomainResult<bool> {
        // Keep terminal input and tool bodies out of the archive transaction.
        const SQL: &str = "SELECT EXISTS(SELECT 1 FROM resources
            WHERE parent_id = $1 AND deleted_at IS NULL AND (
                (kind = 'agent_input' AND state IN ('received', 'scheduled')) OR
                (kind = 'agent_interaction' AND state = 'open') OR
                (kind = 'tool_call' AND state <> 'completed') OR
                (kind = 'process' AND state IN ('queued', 'starting', 'running'))
            )) OR EXISTS(SELECT 1 FROM agent_runtime_locks WHERE agent_id = $1 AND lease_expires_at >= $2)";
        super::transactions::on_connection!(self, |conn| sqlx::query_scalar(SQL)
            .bind(agent.encode())
            .bind(super::fmt_ts(now))
            .fetch_one(conn)
            .await
            .map_err(db_error))
    }

    async fn cancel_archived_factory_gate(
        &mut self,
        gate: &StoredResource,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        super::factory_runs::cancel_archived_gate(self, gate, now).await
    }

    async fn stage_factory_run(
        &mut self,
        expected: Option<StoredResource>,
        updated: StoredResource,
        gate: Option<(Option<StoredResource>, StoredResource)>,
        scope_agents: &[StoredResource],
    ) -> DomainResult<bool> {
        super::factory_runs::transition(self, expected, updated, gate, scope_agents).await
    }

    async fn stage_resolution(
        &mut self,
        interaction: StoredResource,
        claim: Option<StoredResource>,
        results: &mut [AgentEvent],
    ) -> DomainResult<bool> {
        if interaction.kind != "agent_interaction"
            || interaction.state.as_deref() != Some("resolved")
        {
            return Err(DomainError::validation("expected a resolved interaction"));
        }
        super::validate_tool_results(claim.iter(), results)?;
        if !self.update_if_state(&interaction, "open").await? {
            return Ok(false);
        }
        let is_question = interaction.payload["interaction_kind"] == "question";
        if let Some(tool) = claim {
            if tool.kind != "tool_call"
                || tool.org_id != interaction.org_id
                || tool.project_id != interaction.project_id
                || tool.parent_id != interaction.parent_id
                || interaction.payload["tool_call_id"] != tool.id
            {
                return Err(DomainError::validation(
                    "tool does not belong to interaction",
                ));
            }
            let expected = if is_question {
                "waiting"
            } else {
                "awaiting_permission"
            };
            if !self.update_if_state(&tool, expected).await? {
                return Ok(false);
            }
        } else if !is_question {
            return Err(DomainError::validation(
                "a permission interaction requires a matching tool",
            ));
        }
        for event in results {
            self.append_event(event, true).await?;
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_waiting_edit(
        &mut self,
        org_id: PublicId,
        project_id: PublicId,
        agent_id: PublicId,
        input_id: PublicId,
        edit: BacklogEdit,
        cancellations: Vec<(StoredResource, StoredResource)>,
        results: &mut [AgentEvent],
        now: DateTime<Utc>,
    ) -> DomainResult<StoredResource> {
        super::validate_tool_results(cancellations.iter().map(|(_, next)| next), results)?;
        let input = self
            .edit_waiting_input(
                org_id,
                project_id,
                agent_id,
                input_id,
                edit,
                cancellations,
                now,
            )
            .await?;
        for event in results {
            self.append_event(event, true).await?;
        }
        Ok(input)
    }

    async fn lookup_input_replay(
        &mut self,
        rec: &StoredResource,
    ) -> DomainResult<Option<StoredResource>> {
        let (_, prior) = self.lock_input_admission(rec).await?;
        Ok(prior)
    }

    async fn stage_input_claim(
        &mut self,
        id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
        mode: Option<&str>,
        agent_change: Option<(StoredResource, StoredResource)>,
    ) -> DomainResult<Option<StoredResource>> {
        let agent = if let Some((prior, next)) = agent_change {
            if prior.kind != "agent"
                || prior.id != agent_id
                || next.state.as_deref() != Some("active")
                || !self.replace_if_unchanged(Some(&prior), &next).await?
            {
                return Ok(None);
            }
            prior
        } else if let Some(agent) = self.get_for_update("agent", agent_id).await? {
            agent
        } else {
            return Ok(None);
        };
        let Some(input) = self.get_for_update("agent_input", id).await? else {
            return Ok(None);
        };
        if input.parent_id.as_deref() != Some(agent_id)
            || agent.org_id != input.org_id
            || agent.project_id != input.project_id
            || agent.state.as_deref() != Some("active")
            || input.state.as_deref() != Some("received")
            || mode.is_some_and(|expected| input.payload["delivery_mode"] != expected)
            || !self.matches_pause(&agent, &input).await?
            || self.has_earlier_input(&input).await?
            || !self
                .change_state(&input, "received", "resolved", now)
                .await?
        {
            return Ok(None);
        }
        Ok(Some(input))
    }

    async fn stage_input(
        &mut self,
        rec: StoredResource,
        limit: usize,
        cancellations: Vec<(StoredResource, StoredResource)>,
        results: &mut [AgentEvent],
    ) -> DomainResult<StoredResource> {
        if rec.kind != "agent_input"
            || !matches!(rec.state.as_deref(), Some("scheduled" | "received"))
        {
            return Err(DomainError::validation("expected a pending input"));
        }
        let (input, inserted) = self.enqueue(rec, limit).await?;
        if inserted {
            // A stale cancellation has precedence over validating results
            // for a snapshot that is no longer applicable.
            let validation =
                super::validate_tool_results(cancellations.iter().map(|(_, next)| next), results);
            self.apply_cancellations(&input, cancellations).await?;
            validation?;
            for event in results {
                self.append_event(event, true).await?;
            }
        }
        Ok(input)
    }

    async fn stage_cron_input(
        &mut self,
        trigger: (StoredResource, StoredResource),
        profile_launch: Option<(StoredResource, StoredResource)>,
        input: StoredResource,
        limit: usize,
    ) -> DomainResult<Option<StoredResource>> {
        let (before, after) = trigger;
        if before.kind != "cron_trigger"
            || input.kind != "agent_input"
            || input.state.as_deref() != Some("received")
            || input.org_id != before.org_id
            || input.project_id != before.project_id
            || input.name.is_none()
        {
            return Err(DomainError::validation("invalid cron input scope"));
        }
        if !self.replace_if_unchanged(Some(&before), &after).await? {
            return Ok(None);
        }
        if let Some((profile, agent)) = profile_launch {
            if profile.kind != "agent_profile"
                || agent.kind != "agent"
                || input.parent_id.as_ref() != Some(&agent.id)
                || profile.org_id != input.org_id
                || profile.project_id != input.project_id
                || agent.org_id != input.org_id
                || agent.project_id != input.project_id
                || agent.payload["agent_profile_id"] != profile.id
            {
                return Err(DomainError::validation("invalid cron profile launch"));
            }
            if !self.replace_if_unchanged(Some(&profile), &profile).await?
                || !self.replace_if_unchanged(None, &agent).await?
            {
                return Ok(None);
            }
        }
        let (saved, inserted) = self.enqueue(input, limit).await?;
        if !inserted
            && saved
                .payload
                .pointer("/content_blocks/0/metadata/cron_trigger_id")
                .and_then(|id| id.as_str())
                != Some(&before.id)
        {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::IdempotencyKeyConflict,
                "cron input key already used",
            ));
        }
        Ok(Some(saved))
    }

    async fn commit(self: Box<Self>) -> DomainResult<()> {
        (*self).commit().await
    }
}
