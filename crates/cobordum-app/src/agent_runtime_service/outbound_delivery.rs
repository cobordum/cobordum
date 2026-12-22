//! Persist delivery work before attempting external I/O. Only a successful
//! compare-and-write can start an attempt. A crash after the receiver accepts
//! a request can lead to redelivery with the same webhook ID or trace IDs.
//! Never persist resolved credentials, request headers, URLs or response text.
use super::*;
use crate::platform_service::{
    CRON_DELIVERY, KIND_EVENT_WEBHOOK, KIND_INTEGRATION, KIND_OTEL_EXPORTER, unpack_credentials,
};
use cobordum_domain::integration::Integration;
use cobordum_domain::webhook::{EventWebhook, OtelExporter, WebhookEventType};
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::json;
use tokio::sync::Semaphore;

const MAX_ATTEMPTS: u64 = 3;
const LEASE_SECONDS: i64 = 90;
static DELIVERY_SLOTS: Semaphore = Semaphore::const_new(16);

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Source {
    Cron {
        body: serde_json::Value,
    },
    Event {
        agent_id: PublicId,
        event_id: PublicId,
        sequence: i64,
    },
    // Tool updates have no append-only event record, only the call's own row,
    // which later transitions overwrite. Keep a snapshot of the reported state
    // until the job is terminal.
    Update {
        update: Box<ToolCallUpdateEvent>,
    },
    Trace {
        agent_id: PublicId,
        turn_id: PublicId,
    },
}

impl Source {
    fn kind(&self) -> &'static str {
        match self {
            Self::Cron { .. } => CRON_DELIVERY,
            Self::Trace { .. } => "otel_export_delivery",
            _ => "webhook_delivery",
        }
    }

    fn destination_kind(&self) -> &'static str {
        match self {
            Self::Cron { .. } => KIND_INTEGRATION,
            Self::Trace { .. } => KIND_OTEL_EXPORTER,
            _ => KIND_EVENT_WEBHOOK,
        }
    }

    fn job(&self, destination: &StoredResource, now: DateTime<Utc>) -> StoredResource {
        StoredResource {
            id: self.key(&destination.id),
            org_id: destination.org_id.clone(),
            project_id: destination.project_id.clone(),
            parent_id: Some(destination.id.clone()),
            kind: self.kind().to_owned(),
            name: None,
            state: Some("pending".to_owned()),
            payload: json!({"source":self,"attempts":0}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    fn key(&self, destination: &str) -> String {
        match self {
            Self::Cron { body } => body["idempotency_key"].as_str().unwrap_or_default().into(),
            Self::Event { event_id, .. } => format!("whd_{destination}_{event_id}"),
            // A call never re-enters a state, so this names one transition.
            Self::Update { update } => format!(
                "whd_{destination}_{}_{}",
                update.tool_call_id,
                update.state.as_str()
            ),
            Self::Trace { turn_id, .. } => format!("otd_{destination}_{turn_id}"),
        }
    }
}

fn sampled(turn: PublicId, percent: f64) -> bool {
    // Keep the existing deterministic FNV bucket for a whole turn.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in turn.encode().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 10_000 < (percent * 100.0).round() as u64
}

async fn destinations(
    tx: &mut dyn ResourceWritePort,
    kind: &str,
    org: PublicId,
    project: PublicId,
) -> DomainResult<Vec<StoredResource>> {
    let (org, project) = (org.encode(), project.encode());
    let mut rows = tx
        .list(
            kind,
            ResourceFilter {
                org_id: Some(&org),
                project_id: Some(&project),
                ..Default::default()
            },
        )
        .await?;
    rows.retain(|row| {
        row.payload["id"] == row.id
            && row.payload["org_id"] == org
            && row.payload["project_id"] == project
            && row.payload["enabled"] == true
    });
    Ok(rows)
}

impl AgentRuntimeService {
    /// All sequenced events in an application write pass through this boundary.
    /// Snapshot one project's destinations once, even for a cancellation batch.
    /// The source, its events and the jobs either all commit or all roll back.
    pub(super) async fn commit_events(
        &self,
        tx: Box<dyn ResourceWritePort>,
        events: &[AgentEvent],
    ) -> DomainResult<()> {
        self.commit_tool_changes(tx, events, &[]).await
    }

    /// Commit tool transitions together with their events and webhook jobs.
    /// The live copies are published afterwards and remain best effort.
    pub(super) async fn commit_tool_changes(
        &self,
        mut tx: Box<dyn ResourceWritePort>,
        events: &[AgentEvent],
        updates: &[ToolCallUpdateEvent],
    ) -> DomainResult<()> {
        let Some((org, project)) = events
            .first()
            .map(|e| (e.org_id, e.project_id))
            .or_else(|| updates.first().map(|u| (u.org_id, u.project_id)))
        else {
            return tx.commit().await;
        };
        let configs = destinations(&mut *tx, KIND_EVENT_WEBHOOK, org, project).await?;
        let now = self.deps.clock.now();
        let mut jobs = Vec::new();
        for event in events {
            if event.org_id != org || event.project_id != project {
                return Err(DomainError::internal(
                    "event batch crosses project boundary",
                ));
            }
            let source = Source::Event {
                agent_id: event.agent_id,
                event_id: event.id,
                sequence: event.sequence,
            };
            for config in &configs {
                if matches_webhook(
                    config,
                    event.event_kind.into(),
                    event.agent_profile_id,
                    event.agent_id,
                ) {
                    jobs.push(source.job(config, now));
                }
            }
        }
        for update in updates {
            if update.org_id != org || update.project_id != project {
                return Err(DomainError::internal(
                    "tool update batch crosses project boundary",
                ));
            }
            let source = Source::Update {
                update: Box::new(update.clone()),
            };
            for config in configs.iter().filter(|config| {
                matches_webhook(
                    config,
                    WebhookEventType::ToolCallUpdate,
                    update.agent_profile_id,
                    update.agent_id,
                )
            }) {
                let job = source.job(config, now);
                // The caller holds the tool row. A repeated report of the same
                // state must not undo the change it accompanies.
                if tx.lock(&job.kind, &job.id).await?.is_none() {
                    jobs.push(job);
                }
            }
        }
        for job in &jobs {
            tx.insert(job).await?;
        }
        tx.commit().await?;
        // Losing the publisher at any subsequent await is safe. Stream readers
        // replay the log, and maintenance can claim pending jobs by the same ID.
        for event in events {
            self.publish_committed_event(event).await;
        }
        for update in updates {
            self.publish_tool_call_update(update).await;
        }
        for job in jobs {
            self.try_start_delivery(job);
        }
        Ok(())
    }

    pub(super) async fn stage_trace_exports(
        &self,
        tx: &mut dyn ResourceWritePort,
        org: PublicId,
        project: PublicId,
        agent_id: PublicId,
        turn_id: PublicId,
    ) -> DomainResult<Vec<StoredResource>> {
        let configs = destinations(tx, KIND_OTEL_EXPORTER, org, project).await?;
        let source = Source::Trace { agent_id, turn_id };
        let now = self.deps.clock.now();
        let jobs = configs
            .iter()
            .filter(|r| {
                OtelExporter::deserialize(&r.payload)
                    .is_ok_and(|e| sampled(turn_id, e.sample_percent))
            })
            .map(|r| source.job(r, now));
        // A cancellation can close a turn that already published its outcome.
        let mut fresh = Vec::new();
        for job in jobs {
            if tx.lock(&job.kind, &job.id).await?.is_none() {
                tx.insert(&job).await?;
                fresh.push(job);
            }
        }
        Ok(fresh)
    }

    /// The caller can stop scanning when the process has no free slots. Work
    /// stays pending in SQL for the next maintenance pass.
    pub(crate) fn try_start_delivery(&self, job: StoredResource) -> bool {
        let now = self.deps.clock.now();
        let attempts = job.payload["attempts"].as_u64().unwrap_or_default();
        let delay = match job.state.as_deref() {
            Some("pending") => match attempts {
                0 => 0,
                1 => 30,
                _ => 120,
            },
            Some("sending") => LEASE_SECONDS,
            _ => return true,
        };
        if delay > 0 && now.signed_duration_since(job.updated_at).num_seconds() < delay {
            return true;
        }
        let Ok(permit) = DELIVERY_SLOTS.try_acquire() else {
            return false;
        };
        let service = self.clone();
        tokio::spawn(async move {
            let _slot = permit;
            if service.attempt_delivery(&job, attempts).await.is_err() {
                tracing::warn!(delivery_id=%job.id,"could not persist delivery attempt");
            }
        });
        true
    }

    async fn attempt_delivery(&self, job: &StoredResource, attempts: u64) -> DomainResult<()> {
        let mut claimed = job.clone();
        claimed.state = Some("sending".to_owned());
        claimed.updated_at = self.deps.clock.now();
        claimed.payload["attempts"] = json!(attempts.saturating_add(1));
        if attempts >= MAX_ATTEMPTS {
            // The final lease expired without an acknowledged outcome.
            claimed.state = Some("failed".to_owned());
            claimed.payload = json!({"attempts":attempts,"error_code":"lease_expired"});
        }
        let won = self
            .deps
            .resources
            .compare_and_write(vec![(Some(job.clone()), claimed.clone())])
            .await?;
        if !won || attempts >= MAX_ATTEMPTS {
            return Ok(());
        }
        let result = tokio::time::timeout(Duration::from_secs(60), self.send_delivery(&claimed))
            .await
            .unwrap_or_else(|_| {
                Err(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "delivery deadline exceeded",
                ))
            });
        let mut settled = claimed.clone();
        settled.updated_at = self.deps.clock.now();
        let can_retry = attempts + 1 < MAX_ATTEMPTS;
        let state = match &result {
            Ok(None) => "canceled",
            Ok(Some(200..=299)) => "delivered",
            Ok(Some(408 | 425 | 429 | 500..=599)) if can_retry => "pending",
            Err(err)
                if can_retry
                    && matches!(
                        err.code,
                        ErrorCode::InternalError
                            | ErrorCode::UpstreamUnavailable
                            | ErrorCode::ServiceUnavailable
                            | ErrorCode::RateLimited
                    ) =>
            {
                "pending"
            }
            _ => "failed",
        };
        settled.state = Some(state.to_owned());
        settled.payload = json!({
            "attempts":attempts+1,
            "status":result.as_ref().ok().copied().flatten(),
            "error_code":result.as_ref().err().map(|e|e.code),
        });
        if state == "pending" {
            settled.payload["source"] = claimed.payload["source"].clone();
        }
        if state == "failed" || state == "pending" {
            tracing::warn!(delivery_id=%claimed.id,attempt=attempts+1,%state,"delivery was not accepted");
        }
        // A late completion cannot overwrite a newer claim.
        self.deps
            .resources
            .compare_and_write(vec![(Some(claimed), settled)])
            .await?;
        Ok(())
    }

    async fn delivery_secret(
        &self,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<String> {
        self.secret_skill_memory
            .decrypt_project_accessible_secret(org, project, id)
            .await?
            .remove("value")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| DomainError::validation("delivery requires a nonempty generic secret"))
    }

    async fn send_delivery(&self, job: &StoredResource) -> DomainResult<Option<u16>> {
        let source = Source::deserialize(&job.payload["source"])
            .map_err(|_| DomainError::validation("invalid delivery source"))?;
        let Some(parent) = job.parent_id.as_deref() else {
            return Ok(None);
        };
        let Some(dest) = self
            .deps
            .resources
            .get(source.destination_kind(), parent)
            .await?
        else {
            return Ok(None);
        };
        if job.kind != source.kind()
            || dest.org_id != job.org_id
            || dest.project_id != job.project_id
            || dest.payload["id"] != dest.id
            || dest.payload["org_id"].as_str() != job.org_id.as_deref()
            || dest.payload["project_id"].as_str() != job.project_id.as_deref()
            || dest.payload["enabled"] != true
        {
            return Ok(None);
        }
        if let Source::Cron { body } = source {
            return self.send_cron_delivery(job, &dest, &body).await;
        }
        if let Source::Trace { agent_id, turn_id } = source {
            let exp = OtelExporter::deserialize(&dest.payload)
                .map_err(|_| DomainError::validation("invalid exporter"))?;
            exp.validate()?;
            if !sampled(turn_id, exp.sample_percent) {
                return Ok(None);
            }
            self.deps
                .config
                .ssrf_policy
                .validate_endpoint_url(&exp.endpoint_url, "otel_exporter")?;
            let payload = self
                .project_turn_trace(exp.org_id, exp.project_id, agent_id, turn_id, exp.variant)
                .await?;
            let auth = match exp.credential_secret_id {
                Some(id) => Some(self.delivery_secret(exp.org_id, exp.project_id, id).await?),
                None => None,
            };
            let mut headers = BTreeMap::new();
            for (name, id) in &exp.secret_headers {
                headers.insert(
                    name.clone(),
                    self.delivery_secret(exp.org_id, exp.project_id, *id)
                        .await?,
                );
            }
            if !self.delivery_is_current(job, &dest).await? {
                return Ok(None);
            }
            return self
                .deps
                .otel_delivery
                .send_otlp_with_headers(&exp, auth.as_deref(), &headers, &payload)
                .await
                .map(Some);
        }
        let wh = EventWebhook::deserialize(&dest.payload)
            .map_err(|_| DomainError::validation("invalid webhook"))?;
        wh.validate()?;
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(&wh.url, "event_webhook")?;
        // Event type and scope were selected when the job was queued. A
        // subsequent PATCH only updates the transport for this selection.
        let body = match source {
            Source::Event {
                agent_id,
                event_id,
                sequence,
            } => {
                let Some(ev) = self
                    .deps
                    .events
                    .list_events(agent_id, sequence.saturating_sub(1), 1)
                    .await?
                    .into_iter()
                    .next()
                    .filter(|ev| {
                        ev.id == event_id
                            && ev.sequence == sequence
                            && ev.agent_id == agent_id
                            && ev.org_id == wh.org_id
                            && ev.project_id == wh.project_id
                    })
                else {
                    return Ok(None);
                };
                wh.payload_format.body(ev.event_kind.into(), &ev)?
            }
            Source::Update { update }
                if update.org_id == wh.org_id && update.project_id == wh.project_id =>
            {
                wh.payload_format
                    .body(WebhookEventType::ToolCallUpdate, &update)?
            }
            _ => return Ok(None),
        };
        let secret = match wh.signing_secret_id {
            Some(id) => Some(self.delivery_secret(wh.org_id, wh.project_id, id).await?),
            None => None,
        };
        if !self.delivery_is_current(job, &dest).await? {
            return Ok(None);
        }
        self.deps
            .webhook_delivery
            .send_webhook(
                &wh.url,
                &job.id,
                self.deps.clock.now().timestamp(),
                secret.as_deref().map(str::as_bytes),
                &body,
            )
            .await
            .map(Some)
    }

    async fn send_cron_delivery(
        &self,
        job: &StoredResource,
        dest: &StoredResource,
        body: &serde_json::Value,
    ) -> DomainResult<Option<u16>> {
        let itg = Integration::deserialize(&dest.payload)
            .map_err(|_| DomainError::validation("invalid scheduled integration"))?;
        if !itg.connected
            || !itg.kind.supports_schedule()
            || job.name.is_none()
            || body["trigger_id"].as_str() != job.name.as_deref()
            || body["integration_id"] != dest.id
            || body["idempotency_key"] != job.id
        {
            return Ok(None);
        }
        let url = ["webhook_url", "endpoint_url"]
            .iter()
            .find_map(|field| itg.settings[*field].as_str())
            .ok_or_else(|| DomainError::validation("missing scheduled integration endpoint"))?;
        self.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "cron_integration")?;
        let signing_key = if let Some(id) = itg.credential_secret_id {
            let fields = unpack_credentials(
                self.secret_skill_memory
                    .decrypt_project_accessible_secret(itg.org_id, itg.project_id, id)
                    .await?,
            );
            // Never sign with an access token, bot token or the JSON credential bundle.
            ["signing_secret", "webhook_secret", "value"]
                .iter()
                .find_map(|k| fields.get(*k).filter(|s| !s.trim().is_empty()))
                .cloned()
        } else {
            None
        };
        let payload = serde_json::to_vec(body).map_err(|e| DomainError::internal(e.to_string()))?;
        if !self.delivery_is_current(job, dest).await? {
            return Ok(None);
        }
        self.deps
            .webhook_delivery
            .send_webhook(
                url,
                &job.id,
                self.deps.clock.now().timestamp(),
                signing_key.as_deref().map(str::as_bytes),
                &payload,
            )
            .await
            .map(Some)
    }

    async fn delivery_is_current(
        &self,
        job: &StoredResource,
        dest: &StoredResource,
    ) -> DomainResult<bool> {
        // Recheck the lease and destination after asynchronous secret lookup.
        // Never hold database locks while contacting an external endpoint.
        let current = self
            .deps
            .resources
            .compare_and_write(vec![
                (Some(dest.clone()), dest.clone()),
                (Some(job.clone()), job.clone()),
            ])
            .await?;
        if !current
            && self
                .deps
                .resources
                .get(&dest.kind, &dest.id)
                .await?
                .is_some_and(|row| row.payload["enabled"] == true)
        {
            // A live edit while resolving credentials must retry with a fresh
            // snapshot. An obsolete lease still cannot settle the job.
            return Err(DomainError::new(
                ErrorCode::ServiceUnavailable,
                "delivery configuration changed",
            ));
        }
        Ok(current)
    }
}

fn matches_webhook(
    row: &StoredResource,
    kind: WebhookEventType,
    profile: Option<PublicId>,
    agent: PublicId,
) -> bool {
    EventWebhook::deserialize(&row.payload).is_ok_and(|wh| wh.matches(kind, profile, agent))
}
