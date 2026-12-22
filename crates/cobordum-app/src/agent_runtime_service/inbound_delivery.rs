//! An inbound provider delivery and its queue admission share one transaction.
//! Use the original delivery keys so retries across an upgrade stay idempotent.
use super::*;
use crate::auth_org_service::KIND_PROJECT;
use crate::platform_service::{KIND_INTEGRATION, KIND_INTEGRATION_SUB};
use cobordum_domain::bearer_token::hash_token_sha256;
use cobordum_domain::integration::IntegrationSubscription;

const KIND_INBOUND_DEDUP: &str = "integration_inbound_dedup";

impl AgentRuntimeService {
    /// Only call after verifying the request for the supplied integration snapshot.
    pub async fn dispatch_integration_event(
        &self,
        integrations: &[Integration],
        event_kind: &str,
        conversation_keys: &[String],
        delivery_id: &str,
        text: &str,
    ) -> DomainResult<usize> {
        if text.trim().is_empty() {
            return Ok(0);
        }
        let mut count = 0;
        let mut backlog_full = false;
        for itg in integrations.iter().filter(|i| i.connected && i.enabled) {
            let subscriptions = self
                .deps
                .resources
                .list(
                    KIND_INTEGRATION_SUB,
                    Some(&itg.org_id.encode()),
                    Some(&itg.project_id.encode()),
                    Some(&itg.id.encode()),
                    false,
                )
                .await?;
            for row in subscriptions {
                let Ok(sub) =
                    serde_json::from_value::<IntegrationSubscription>(row.payload.clone())
                else {
                    continue;
                };
                let Some(agent_id) = sub.agent_id else {
                    continue;
                };
                if sub.id.encode() != row.id
                    || sub.integration_id != itg.id
                    || sub.org_id != itg.org_id
                    || sub.project_id != itg.project_id
                    || (!sub.event_kinds.is_empty()
                        && !sub
                            .event_kinds
                            .iter()
                            .any(|e| e == "*" || e.eq_ignore_ascii_case(event_kind)))
                    || (sub.conversation_key != "*"
                        && !conversation_keys.contains(&sub.conversation_key))
                {
                    continue;
                }
                let admitted = self
                    .admit_integration_input(itg, &row, agent_id, event_kind, delivery_id, text)
                    .await;
                let input = match admitted {
                    Ok(Some(input)) => input,
                    Ok(None) => continue,
                    Err(err) if err.code == ErrorCode::AgentBacklogFull => {
                        backlog_full = true;
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                self.dispatch_async(input).await;
                let _ = self
                    .audit
                    .record(
                        Some(itg.org_id),
                        Some(itg.project_id),
                        None,
                        AuditCategory::Integration,
                        "integration.inbound_dispatched",
                        Some(agent_id.encode()),
                        AuditOutcome::Succeeded,
                        Some("webhook"),
                        serde_json::json!({
                            "integration_id":itg.id,
                            "event_kind":event_kind,
                            "delivery_id":delivery_id,
                        }),
                    )
                    .await;
                count += 1;
            }
        }
        // Already committed recipients will deduplicate if the provider retries.
        if backlog_full {
            return Err(DomainError::new(
                ErrorCode::ServiceUnavailable,
                "integration target backlog is full",
            ));
        }
        Ok(count)
    }

    async fn admit_integration_input(
        &self,
        itg: &Integration,
        subscription: &StoredResource,
        agent_id: PublicId,
        event_kind: &str,
        delivery_id: &str,
        text: &str,
    ) -> DomainResult<Option<AgentInputRecord>> {
        let org = itg.org_id.encode();
        let project = itg.project_id.encode();
        let integration = itg.id.encode();
        let lock = self.get_input_lock(agent_id).await;
        let _guard = lock.lock().await;
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let scoped = |r: &StoredResource| {
            r.org_id.as_deref() == Some(&org) && r.project_id.as_deref() == Some(&project)
        };
        // Project deletion and disconnect must serialize with an in-flight delivery.
        if !tx.lock(KIND_PROJECT, &project).await?.is_some_and(|p| {
            p.org_id.as_deref() == Some(&org) && p.state.as_deref() == Some("active")
        }) || !tx
            .lock(KIND_INTEGRATION, &integration)
            .await?
            .as_ref()
            .is_some_and(|r| scoped(r) && itg.matches_snapshot(&r.payload))
            || tx
                .lock(KIND_INTEGRATION_SUB, &subscription.id)
                .await?
                .as_ref()
                != Some(subscription)
        {
            return Ok(None);
        }
        let dedup_key = hash_token_sha256(&format!("{integration}:{agent_id}:{delivery_id}"));
        if tx.lock(KIND_INBOUND_DEDUP, &dedup_key).await?.is_some() {
            return Ok(None);
        }
        let Some(row) = tx
            .lock(KIND_AGENT, &agent_id.encode())
            .await?
            .filter(scoped)
        else {
            return Ok(None);
        };
        let agent: AgentRecord = serde_json::from_value(row.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if agent.id != agent_id
            || agent.org_id != itg.org_id
            || agent.project_id != itg.project_id
            || agent.state != AgentState::Active
        {
            return Ok(None);
        }
        let blocks = vec![ContentBlock::Text {
            text: text.to_owned(),
            metadata: Some(serde_json::json!({
                "integration_id":itg.id,"integration_kind":itg.kind,"event_kind":event_kind,"delivery_id":delivery_id,
            })),
        }];
        let input = self.content_input(
            &agent,
            blocks,
            AgentInputDeliveryMode::Queued,
            None,
            None,
            None,
            TaintLevel::Untrusted,
        )?;
        let saved = tx
            .stage_input(
                Self::input_resource(&input, None, false)?,
                MAX_PENDING_AGENT_CONTENT_INPUTS,
                Vec::new(),
                &mut [],
            )
            .await?;
        let queued = serde_json::from_value(saved.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        tx.insert(&StoredResource {
            id: dedup_key,
            org_id: Some(org),
            project_id: Some(project),
            parent_id: Some(integration),
            kind: KIND_INBOUND_DEDUP.to_owned(),
            name: Some(delivery_id.to_owned()),
            state: Some("dispatched".to_owned()),
            payload: serde_json::json!({
                "agent_id":agent_id,"input_id":input.id,
                "delivery_id":delivery_id,"event_kind":event_kind,
            }),
            created_at: input.created_at,
            updated_at: input.created_at,
            deleted_at: None,
        })
        .await?;
        tx.commit().await?;
        Ok(Some(queued))
    }
}
