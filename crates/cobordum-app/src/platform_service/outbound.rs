//! Creation shares the transactional rules used by PATCH and secret grants.
use super::*;
use cobordum_domain::webhook::WebhookPayloadFormat;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtelExporterOptions {
    pub name: Option<String>,
    #[serde(alias = "endpoint")]
    pub endpoint_url: String,
    #[serde(default)]
    pub variant: OtelExporterVariant,
    #[serde(default)]
    pub encoding: OtelExporterEncoding,
    #[serde(default)]
    pub auth_kind: OtelAuthKind,
    pub auth_options: Option<serde_json::Value>,
    pub credential_secret_id: Option<PublicId>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_headers: BTreeMap<String, PublicId>,
    #[serde(default = "all_turns")]
    pub sample_percent: f64,
}

fn all_turns() -> f64 {
    100.0
}

impl PlatformService {
    /// Delete under the same live project grant and row locks used by writes.
    /// A role change after authentication must also apply to this operation.
    pub async fn delete_delivery_destination(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let kind = match id.kind() {
            IdKind::EventWebhook => KIND_EVENT_WEBHOOK,
            IdKind::OtelExporter => KIND_OTEL_EXPORTER,
            _ => return Err(DomainError::validation("invalid delivery destination ID")),
        };
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let row = tx
            .lock(kind, &id.encode())
            .await?
            .filter(|r| {
                r.org_id.as_deref() == Some(&org.encode())
                    && r.project_id.as_deref() == Some(&project.encode())
            })
            .ok_or_else(|| DomainError::not_found("delivery configuration not found"))?;
        tx.remove(&row, self.deps.clock.now()).await?;
        tx.commit().await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_event_webhook(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        scope_type: WebhookScopeType,
        agent_profile_id: Option<PublicId>,
        agent_id: Option<PublicId>,
        url: &str,
        event_types: Vec<WebhookEventType>,
        signing_secret_id: Option<PublicId>,
    ) -> DomainResult<EventWebhook> {
        self.create_event_webhook_with_format(
            ctx,
            org_id,
            project_id,
            scope_type,
            agent_profile_id,
            agent_id,
            url,
            event_types,
            signing_secret_id,
            WebhookPayloadFormat::Raw,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_event_webhook_with_format(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        scope_type: WebhookScopeType,
        agent_profile_id: Option<PublicId>,
        agent_id: Option<PublicId>,
        url: &str,
        event_types: Vec<WebhookEventType>,
        signing_secret_id: Option<PublicId>,
        payload_format: WebhookPayloadFormat,
    ) -> DomainResult<EventWebhook> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let now = self.deps.clock.now();
        let wh = EventWebhook {
            id: PublicId::new(IdKind::EventWebhook),
            org_id,
            project_id,
            scope_type,
            agent_profile_id,
            agent_id,
            url: url.to_owned(),
            event_types,
            payload_format,
            signing_secret_id,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.secret_skill_memory
            .save_credential_consumer(
                ctx,
                None,
                &StoredResource {
                    id: wh.id.encode(),
                    org_id: Some(org_id.encode()),
                    project_id: Some(project_id.encode()),
                    parent_id: Some(project_id.encode()),
                    kind: KIND_EVENT_WEBHOOK.to_owned(),
                    name: Some(wh.url.clone()),
                    state: Some("enabled".to_owned()),
                    payload: serde_json::to_value(&wh)
                        .map_err(|e| DomainError::internal(e.to_string()))?,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                },
            )
            .await?;
        Ok(wh)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_otel_exporter(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        endpoint_url: &str,
        variant: OtelExporterVariant,
        encoding: OtelExporterEncoding,
        auth_kind: OtelAuthKind,
        credential_secret_id: Option<PublicId>,
        headers: BTreeMap<String, String>,
        sample_percent: f64,
    ) -> DomainResult<OtelExporter> {
        self.create_otel_exporter_with_options(
            ctx,
            org_id,
            project_id,
            OtelExporterOptions {
                name: Some(name.to_owned()),
                endpoint_url: endpoint_url.to_owned(),
                variant,
                encoding,
                auth_kind,
                auth_options: None,
                credential_secret_id,
                headers,
                secret_headers: BTreeMap::new(),
                sample_percent,
            },
        )
        .await
    }

    pub async fn create_otel_exporter_with_options(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        options: OtelExporterOptions,
    ) -> DomainResult<OtelExporter> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let OtelExporterOptions {
            name,
            endpoint_url,
            variant,
            encoding,
            auth_kind,
            auth_options,
            credential_secret_id,
            headers,
            secret_headers,
            sample_percent,
        } = options;
        if let Some(name) = &name {
            cobordum_domain::identity::validate_indexed_text("OTel exporter name", name)?;
        }
        let now = self.deps.clock.now();
        let exp = OtelExporter {
            id: PublicId::new(IdKind::OtelExporter),
            org_id,
            project_id,
            name: name.as_deref().unwrap_or("OTel").trim().to_owned(),
            endpoint_url,
            variant,
            encoding,
            auth_kind,
            auth_options,
            credential_secret_id,
            headers,
            secret_headers,
            sample_percent,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.secret_skill_memory
            .save_credential_consumer(
                ctx,
                None,
                &StoredResource {
                    id: exp.id.encode(),
                    org_id: Some(org_id.encode()),
                    project_id: Some(project_id.encode()),
                    parent_id: Some(project_id.encode()),
                    kind: KIND_OTEL_EXPORTER.to_owned(),
                    name: Some(exp.name.clone()),
                    state: Some("enabled".to_owned()),
                    payload: serde_json::to_value(&exp)
                        .map_err(|e| DomainError::internal(e.to_string()))?,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                },
            )
            .await?;
        Ok(exp)
    }
}
