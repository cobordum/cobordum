//! Project-scoped integration management. Subscription identity and removal
//! are serialized with queue admission on the project and integration rows.
use super::*;
use cobordum_ports::storage::{ResourceFilter, ResourceWritePort};
use serde_json::{Value, json};

/// Inline credential values stay out of debug logs.
pub enum IntegrationCredential {
    Existing(PublicId),
    Inline(BTreeMap<String, String>),
}

impl std::fmt::Debug for IntegrationCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Existing(id) => formatter.debug_tuple("Existing").field(id).finish(),
            Self::Inline(_) => formatter.write_str("Inline([REDACTED])"),
        }
    }
}

/// Multi-field integration credentials can be encoded in a generic secret.
/// Resolve all providers through the same representation after decryption.
pub fn unpack_credentials(credentials: BTreeMap<String, String>) -> BTreeMap<String, String> {
    credentials
        .get("value")
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or(credentials)
}

fn integration_payload(
    kind: IntegrationKind,
    credentials: BTreeMap<String, String>,
) -> DomainResult<(SecretKind, BTreeMap<String, String>)> {
    if credentials.is_empty() || credentials.values().any(|value| value.trim().is_empty()) {
        return Err(DomainError::validation("empty integration credentials"));
    }
    let contains = |names: &[&str]| names.iter().all(|key| credentials.contains_key(*key));
    let secret_kind = match kind {
        IntegrationKind::SlackThread
            if contains(&[
                "access_token",
                "client_id",
                "client_secret",
                "signing_secret",
            ]) =>
        {
            SecretKind::SlackAppCredentials
        }
        IntegrationKind::GithubPr if contains(&["app_id", "private_key", "webhook_secret"]) => {
            SecretKind::GithubAppCredentials
        }
        _ if credentials.len() == 1 && contains(&["access_token"]) => SecretKind::OauthTokenSet,
        _ => SecretKind::Generic,
    };
    if secret_kind == SecretKind::Generic && !(credentials.len() == 1 && contains(&["value"])) {
        let json = serde_json::to_string(&credentials)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        Ok((secret_kind, BTreeMap::from([("value".to_owned(), json)])))
    } else {
        Ok((secret_kind, credentials))
    }
}

impl PlatformService {
    pub async fn create_integration(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        name: &str,
        kind: IntegrationKind,
        settings: serde_json::Value,
    ) -> DomainResult<Integration> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let settings = self.integration_settings(ctx, kind, settings)?;
        validate_name(name)?;
        let now = self.deps.clock.now();
        let itg = Integration {
            id: PublicId::new(IdKind::Integration),
            org_id,
            project_id,
            name: name.trim().to_owned(),
            kind,
            enabled: true,
            connected: false,
            setup_revision: 1,
            approvers_user_id: settings
                .get("allowed_approver_ids")
                .map(|_| ctx.principal_id),
            settings,
            credential_secret_id: None,
            created_at: now,
            updated_at: now,
        };
        self.secret_skill_memory
            .save_credential_consumer(
                ctx,
                None,
                &StoredResource {
                    id: itg.id.encode(),
                    org_id: Some(org_id.encode()),
                    project_id: Some(project_id.encode()),
                    parent_id: Some(project_id.encode()),
                    kind: KIND_INTEGRATION.to_owned(),
                    name: Some(itg.name.clone()),
                    state: Some("enabled".to_owned()),
                    payload: serde_json::to_value(&itg)
                        .map_err(|e| DomainError::internal(e.to_string()))?,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                },
            )
            .await?;
        Ok(itg)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_integration_subscription(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
        agent_id: Option<PublicId>,
        agent_profile_id: Option<PublicId>,
        event_kinds: Vec<String>,
        conversation_kind: String,
        conversation_key: String,
    ) -> DomainResult<IntegrationSubscription> {
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org_id, project_id, Action::ProjectManage)
            .await?;
        let row = lock_integration(&mut *tx, org_id, project_id, integration_id).await?;
        let agent = agent_id
            .filter(|id| id.kind() == IdKind::Agent && agent_profile_id.is_none())
            .ok_or_else(|| DomainError::validation("subscriptions require exactly one agent_id"))?;
        let sub = stage_subscription(
            &mut *tx,
            &row,
            agent,
            event_kinds,
            conversation_kind,
            conversation_key,
            self.deps.clock.now(),
        )
        .await?;
        tx.commit().await?;
        Ok(sub)
    }

    pub fn integration_definitions(&self) -> serde_json::Value {
        let definitions = builtin_integration_definitions();
        let data = definitions
            .iter()
            .map(|d| {
                json!({
                    "integration_kind":d.kind,"capabilities":d.kind.capabilities()
                })
            })
            .collect::<Vec<_>>();
        json!({"definitions": definitions,"data":data})
    }

    pub async fn setup_integration(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
        credential_secret_id: Option<PublicId>,
        settings_patch: Option<serde_json::Value>,
    ) -> DomainResult<Integration> {
        self.setup_integration_if_revision(
            ctx,
            org_id,
            project_id,
            integration_id,
            credential_secret_id.map(IntegrationCredential::Existing),
            settings_patch,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn setup_integration_if_revision(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
        credential: Option<IntegrationCredential>,
        settings_patch: Option<serde_json::Value>,
        expected_revision: Option<u64>,
    ) -> DomainResult<Integration> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let mut rec = self
            .deps
            .resources
            .get(KIND_INTEGRATION, &integration_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("integration not found"))?;
        if rec.org_id.as_deref() != Some(oid_s.as_str())
            || rec.project_id.as_deref() != Some(pid_s.as_str())
        {
            return Err(DomainError::not_found("integration not found in project"));
        }
        let prior = rec.clone();
        let mut itg: Integration = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if expected_revision.is_some_and(|expected| expected != itg.setup_revision) {
            return Err(DomainError::conflict("integration setup revision changed"));
        }
        if credential.is_none()
            && !settings_patch
                .as_ref()
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
        {
            return Err(DomainError::validation(
                "provide credentials or integration settings",
            ));
        }
        if let Some(patch) = settings_patch {
            let patch = self.integration_settings(ctx, itg.kind, patch)?;
            if patch.get("allowed_approver_ids").is_some() {
                itg.approvers_user_id = Some(ctx.principal_id);
            }
            if let (Some(dst), Some(src)) = (itg.settings.as_object_mut(), patch.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            } else {
                itg.settings = patch;
            }
        }
        let mut inline = None;
        match credential {
            Some(IntegrationCredential::Existing(id)) => itg.credential_secret_id = Some(id),
            Some(IntegrationCredential::Inline(credentials)) => {
                let (kind, payload) = integration_payload(itg.kind, credentials)?;
                let secret = self.secret_skill_memory.prepare_secret(
                    ctx,
                    org_id,
                    &format!("integration-{}", itg.name),
                    kind,
                    SecretOwnerKind::Project,
                    Some(project_id),
                    payload,
                    json!({"integration_id":integration_id}),
                )?;
                itg.credential_secret_id = Some(secret.meta.id);
                inline = Some(secret);
            }
            None => {}
        }
        let now = self.deps.clock.now();
        itg.advance_setup_revision()?;
        itg.connected = true;
        itg.updated_at = now;
        rec.payload =
            serde_json::to_value(&itg).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.state = Some("connected".to_owned());
        rec.updated_at = now;
        self.secret_skill_memory
            .save_credential_consumer_with_secret(ctx, Some(&prior), &rec, inline.as_ref())
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Integration,
                "integration.connected",
                Some(integration_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": itg.name, "kind": itg.kind}),
            )
            .await;
        Ok(itg)
    }

    pub async fn disconnect_integration(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        integration_id: PublicId,
    ) -> DomainResult<Integration> {
        ctx.require_project(org_id, project_id, Action::ProjectManage)?;
        let oid_s = org_id.encode();
        let pid_s = project_id.encode();
        let mut rec = self
            .deps
            .resources
            .get(KIND_INTEGRATION, &integration_id.encode())
            .await?
            .ok_or_else(|| DomainError::not_found("integration not found"))?;
        if rec.org_id.as_deref() != Some(oid_s.as_str())
            || rec.project_id.as_deref() != Some(pid_s.as_str())
        {
            return Err(DomainError::not_found("integration not found in project"));
        }
        let prior = rec.clone();
        let mut itg: Integration = serde_json::from_value(rec.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let now = self.deps.clock.now();
        itg.advance_setup_revision()?;
        itg.connected = false;
        itg.credential_secret_id = None;
        itg.updated_at = now;
        rec.payload =
            serde_json::to_value(&itg).map_err(|e| DomainError::internal(e.to_string()))?;
        rec.state = Some("disconnected".to_owned());
        rec.updated_at = now;
        self.secret_skill_memory
            .save_credential_consumer(ctx, Some(&prior), &rec)
            .await?;
        let _ = self
            .audit
            .record(
                Some(org_id),
                Some(project_id),
                Some(ctx.principal_id),
                AuditCategory::Integration,
                "integration.disconnected",
                Some(integration_id.encode()),
                AuditOutcome::Succeeded,
                Some("api"),
                serde_json::json!({"name": itg.name, "kind": itg.kind}),
            )
            .await;
        Ok(itg)
    }
}

fn validate_name(name: &str) -> DomainResult<()> {
    let name = name.trim();
    if name.len() > 32
        || !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(DomainError::validation(
            "integration name must begin with a letter and use at most 32 letters, digits or hyphens",
        ));
    }
    Ok(())
}

async fn lock_integration(
    tx: &mut dyn ResourceWritePort,
    org: PublicId,
    project: PublicId,
    id: PublicId,
) -> DomainResult<StoredResource> {
    tx.lock(KIND_INTEGRATION, &id.encode())
        .await?
        .filter(|r| {
            r.org_id.as_deref() == Some(&org.encode())
                && r.project_id.as_deref() == Some(&project.encode())
                && r.payload["id"] == r.id
                && r.payload["org_id"] == org.encode()
                && r.payload["project_id"] == project.encode()
        })
        .ok_or_else(|| DomainError::not_found("integration not found in project"))
}

impl PlatformService {
    /// An approver allowlist is a delegation from the configuring user.
    /// The caller can never supply the user ID that backs that delegation.
    pub fn integration_settings(
        &self,
        ctx: &AuthContext,
        kind: IntegrationKind,
        settings: Value,
    ) -> DomainResult<Value> {
        let mut settings = match settings {
            Value::Null => serde_json::Map::new(),
            Value::Object(map) => map,
            _ => {
                return Err(DomainError::validation(
                    "integration settings must be an object",
                ));
            }
        };
        if settings.contains_key("configured_by_user_id")
            || settings.contains_key("approvers_user_id")
        {
            return Err(DomainError::validation(
                "configured_by_user_id is assigned by the server",
            ));
        }
        for key in settings.keys() {
            if Integration::CREDENTIAL_FIELDS
                .iter()
                .any(|name| name.eq_ignore_ascii_case(key))
            {
                return Err(DomainError::validation(
                    "store integration credentials in a secret instead of settings",
                ));
            }
        }
        for key in ["webhook_url", "endpoint_url", "api_base_url"] {
            if let Some(value) = settings.get(key) {
                let url = value
                    .as_str()
                    .ok_or_else(|| DomainError::validation("integration URL must be a string"))?;
                self.deps
                    .config
                    .ssrf_policy
                    .validate_endpoint_url(url, "integration")?;
            }
        }
        if let Some(list) = settings.get("allowed_approver_ids") {
            if ctx.principal_kind != PrincipalKind::User {
                return Err(DomainError::forbidden(
                    "a user must configure integration approvers",
                ));
            }
            if !list.as_array().is_some_and(|ids| {
                ids.iter()
                    .all(|id| id.as_str().is_some_and(|s| !s.trim().is_empty()))
            }) {
                return Err(DomainError::validation(
                    "allowed_approver_ids must be an array of nonempty IDs",
                ));
            }
        }
        kind.normalize_settings(&mut settings)?;
        Ok(Value::Object(settings))
    }

    /// Withdraw dependent schedules and subscriptions together. Disconnect
    /// leaves them intact so that a later setup can resume forwarding.
    pub async fn delete_integration(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let row = lock_integration(&mut *tx, org, project, id).await?;
        let scope = ResourceFilter {
            org_id: row.org_id.as_deref(),
            project_id: row.project_id.as_deref(),
            ..Default::default()
        };
        let now = self.deps.clock.now();
        for sub in tx
            .list(
                KIND_INTEGRATION_SUB,
                ResourceFilter {
                    parent_id: Some(&row.id),
                    ..scope
                },
            )
            .await?
        {
            tx.remove(&sub, now).await?;
        }
        for cron in tx.list(KIND_CRON_TRIGGER, scope).await? {
            if cron.payload["target"]["integration_id"] == row.id {
                tx.remove(&cron, now).await?;
            }
        }
        tx.remove(&row, now).await?;
        tx.commit().await
    }

    pub async fn delete_integration_subscription(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        id: PublicId,
        subscription: PublicId,
    ) -> DomainResult<()> {
        let (mut tx, _) = self
            .auth_org
            .project_write(ctx, org, project, Action::ProjectManage)
            .await?;
        let row = lock_integration(&mut *tx, org, project, id).await?;
        if let Some(sub) = tx
            .lock(KIND_INTEGRATION_SUB, &subscription.encode())
            .await?
            .filter(|r| {
                r.org_id == row.org_id
                    && r.project_id == row.project_id
                    && r.parent_id.as_deref() == Some(&row.id)
            })
        {
            tx.remove(&sub, self.deps.clock.now()).await?;
        }
        tx.commit().await
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionAttachment {
    pub integration_id: PublicId,
    pub conversation: Value,
}

/// Caller owns the project lock and has inserted the new agent in this transaction.
pub(crate) async fn stage_subscriptions(
    tx: &mut dyn ResourceWritePort,
    ctx: &AuthContext,
    org: PublicId,
    project: PublicId,
    agent: PublicId,
    subscriptions: &[SubscriptionAttachment],
    now: DateTime<Utc>,
) -> DomainResult<()> {
    if subscriptions.is_empty() {
        return Ok(());
    }
    ctx.require_project(org, project, Action::ProjectManage)?;
    for item in subscriptions {
        if item.integration_id.kind() != IdKind::Integration {
            return Err(DomainError::validation("invalid integration ID"));
        }
        let row = lock_integration(tx, org, project, item.integration_id).await?;
        let itg: Integration = serde_json::from_value(row.payload.clone())
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if !itg.enabled || !itg.connected {
            return Err(DomainError::conflict(
                "integration is disabled or disconnected",
            ));
        }
        let (kind, key) = itg.kind.conversation_key(&item.conversation)?;
        stage_subscription(tx, &row, agent, Vec::new(), kind, key, now).await?;
    }
    Ok(())
}

async fn stage_subscription(
    tx: &mut dyn ResourceWritePort,
    row: &StoredResource,
    agent: PublicId,
    event_kinds: Vec<String>,
    conversation_kind: String,
    conversation_key: String,
    now: DateTime<Utc>,
) -> DomainResult<IntegrationSubscription> {
    let itg: Integration = serde_json::from_value(row.payload.clone())
        .map_err(|e| DomainError::internal(e.to_string()))?;
    let (org_id, project_id, integration_id) = (itg.org_id, itg.project_id, itg.id);
    let agent_id = Some(agent);
    let agent_profile_id = None;
    let target = tx
        .lock(KIND_AGENT, &agent.encode())
        .await?
        .filter(|r| {
            r.org_id == row.org_id
                && r.project_id == row.project_id
                && r.payload["id"] == r.id
                && r.payload["org_id"] == org_id.encode()
                && r.payload["project_id"] == project_id.encode()
        })
        .ok_or_else(|| DomainError::not_found("agent not found in project"))?;
    if target.state.as_deref() != Some("active") {
        return Err(DomainError::conflict("cannot subscribe an archived agent"));
    }
    let conversation_kind = conversation_kind.trim().to_ascii_lowercase();
    let conversation_key = conversation_key.trim().to_owned();
    if conversation_kind.is_empty() || conversation_key.is_empty() {
        return Err(DomainError::validation("conversation is required"));
    }
    let mut event_kinds: Vec<_> = event_kinds
        .into_iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    if event_kinds.is_empty() || event_kinds.iter().any(|k| k == "*") {
        event_kinds = itg
            .kind
            .subscription_events()
            .iter()
            .map(|k| (*k).to_owned())
            .collect();
    }
    if event_kinds
        .iter()
        .any(|k| !itg.kind.subscription_events().contains(&k.as_str()))
    {
        return Err(DomainError::validation(
            "event kind is not supported by this provider",
        ));
    }
    event_kinds.sort();
    event_kinds.dedup();
    let filter = ResourceFilter {
        org_id: row.org_id.as_deref(),
        project_id: row.project_id.as_deref(),
        parent_id: Some(&row.id),
        ..Default::default()
    };
    for prior in tx.list(KIND_INTEGRATION_SUB, filter).await? {
        let existing: IntegrationSubscription = serde_json::from_value(prior.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if existing.agent_id == agent_id
            && existing.conversation_kind == conversation_kind
            && existing.conversation_key == conversation_key
            && existing.event_kinds == event_kinds
        {
            return Ok(existing);
        }
    }
    let sub = IntegrationSubscription {
        id: PublicId::new(IdKind::IntegrationSubscription),
        org_id,
        project_id,
        integration_id,
        agent_id,
        agent_profile_id,
        event_kinds,
        conversation_kind,
        conversation_key,
        created_at: now,
    };
    tx.insert(&StoredResource {
        id: sub.id.encode(),
        org_id: Some(org_id.encode()),
        project_id: Some(project_id.encode()),
        parent_id: Some(integration_id.encode()),
        kind: KIND_INTEGRATION_SUB.to_owned(),
        name: None,
        state: Some("active".to_owned()),
        payload: serde_json::to_value(&sub).map_err(|e| DomainError::internal(e.to_string()))?,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    })
    .await?;
    Ok(sub)
}
