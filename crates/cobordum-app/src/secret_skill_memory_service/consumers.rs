//! Close the race between validating a credential and attaching it. Probe
//! remote endpoints before entering this transaction. Recheck the live
//! owner, grants and quotas while the organization lock excludes deletion.
use super::*;
use crate::platform_service::{
    KIND_EVENT_WEBHOOK, KIND_INTEGRATION, KIND_MACHINE, KIND_MACHINE_POOL, KIND_OTEL_EXPORTER,
};
use cobordum_domain::integration::Integration;
use cobordum_domain::machine::MachinePool;
use cobordum_domain::webhook::{
    EventWebhook, MAX_OTEL_EXPORTERS_PER_PROJECT, MAX_WEBHOOKS_PER_PROJECT, OtelExporter,
};

struct Consumer {
    org: PublicId,
    project: Option<PublicId>,
    secrets: Vec<PublicId>,
    limit: Option<usize>,
}

impl Consumer {
    fn from_row(row: &StoredResource) -> DomainResult<Self> {
        match row.kind.as_str() {
            KIND_EVENT_WEBHOOK => decode::<EventWebhook>(row)?.validate()?,
            KIND_OTEL_EXPORTER => decode::<OtelExporter>(row)?.validate()?,
            _ => {}
        }
        Self::from_stored(row)
    }

    /// A saved record can break a rule that was added later. It must not keep
    /// its own correction from being saved.
    fn from_stored(row: &StoredResource) -> DomainResult<Self> {
        let (id, org, project, secrets, limit) = match row.kind.as_str() {
            KIND_MACHINE_POOL => {
                let pool: MachinePool = decode(row)?;
                (
                    pool.id,
                    pool.org_id,
                    None,
                    pool.provider_auth_secret_id
                        .into_iter()
                        .chain(pool.settings.default_machine_secret_env.into_values())
                        .collect(),
                    None,
                )
            }
            KIND_INTEGRATION => {
                let itg: Integration = decode(row)?;
                (
                    itg.id,
                    itg.org_id,
                    Some(itg.project_id),
                    itg.credential_secret_id.into_iter().collect(),
                    None,
                )
            }
            KIND_EVENT_WEBHOOK => {
                let wh: EventWebhook = decode(row)?;
                (
                    wh.id,
                    wh.org_id,
                    Some(wh.project_id),
                    wh.signing_secret_id.into_iter().collect(),
                    Some(MAX_WEBHOOKS_PER_PROJECT),
                )
            }
            KIND_OTEL_EXPORTER => {
                let exp: OtelExporter = decode(row)?;
                let secrets = exp
                    .credential_secret_id
                    .into_iter()
                    .chain(exp.secret_headers.into_values())
                    .collect();
                (
                    exp.id,
                    exp.org_id,
                    Some(exp.project_id),
                    secrets,
                    Some(MAX_OTEL_EXPORTERS_PER_PROJECT),
                )
            }
            _ => return Err(DomainError::validation("unknown credential consumer")),
        };
        if row.id != id.encode()
            || row.org_id.as_deref() != Some(&org.encode())
            || row.project_id != project.map(PublicId::encode)
        {
            return Err(DomainError::validation(
                "inconsistent credential consumer identity",
            ));
        }
        Ok(Self {
            org,
            project,
            secrets,
            limit,
        })
    }

    async fn validate(
        &self,
        tx: &mut dyn ResourceWritePort,
        prior: Option<&StoredResource>,
        row: &StoredResource,
    ) -> DomainResult<()> {
        let scope = ResourceFilter {
            org_id: row.org_id.as_deref(),
            project_id: row.project_id.as_deref(),
            ..Default::default()
        };
        if row.kind == KIND_MACHINE_POOL {
            let peers = tx
                .list(
                    KIND_MACHINE_POOL,
                    ResourceFilter {
                        name: row.name.as_deref(),
                        ..scope
                    },
                )
                .await?;
            if peers.iter().any(|other| other.id != row.id) {
                return Err(DomainError::conflict("machine pool name is already in use"));
            }
        }
        // project_write holds the project row across both absence checks and the write.
        if self.project.is_some() {
            // Webhook selection quotas and duplicate checks apply to active
            // subscriptions, including a disabled record being re-enabled.
            let active =
                |r: &StoredResource| r.kind != KIND_EVENT_WEBHOOK || r.payload["enabled"] == true;
            if active(row) {
                let peers = tx.list(&row.kind, scope).await?;
                let mut count = 0;
                for peer in peers
                    .iter()
                    .filter(|other| other.id != row.id && active(other))
                {
                    if duplicate_destination(row, peer) {
                        return Err(DomainError::conflict(
                            "duplicate project integration name or delivery destination",
                        ));
                    }
                    count += 1;
                }
                if let Some(max) = self.limit
                    && count >= max
                {
                    return Err(DomainError::conflict(format!(
                        "project limit of {max} {} records reached",
                        row.kind
                    )));
                }
            }
            if row.kind == KIND_EVENT_WEBHOOK {
                let wh: EventWebhook = decode(row)?;
                use crate::agent_runtime_service::{KIND_AGENT, KIND_AGENT_PROFILE};
                // The target may be gone since. Its webhook must stay editable.
                let kept = match prior {
                    Some(prior) => {
                        let prior: EventWebhook = decode(prior)?;
                        [prior.agent_id, prior.agent_profile_id]
                    }
                    None => [None, None],
                };
                for (kind, id) in [
                    (KIND_AGENT, wh.agent_id),
                    (KIND_AGENT_PROFILE, wh.agent_profile_id),
                ] {
                    if let Some(id) = id
                        && !kept.contains(&Some(id))
                        && !tx.lock(kind, &id.encode()).await?.is_some_and(|target| {
                            target.org_id == row.org_id && target.project_id == row.project_id
                        })
                    {
                        return Err(DomainError::not_found(
                            "webhook target not found in project",
                        ));
                    }
                }
            }
        }
        // Withdrawing the credential must not keep a delivery switched on.
        let disabled = matches!(row.kind.as_str(), KIND_EVENT_WEBHOOK | KIND_OTEL_EXPORTER)
            && row.payload["enabled"] == false;
        let kept = match prior {
            Some(prior) if disabled => Self::from_stored(prior)?.secrets,
            _ => Vec::new(),
        };
        for id in self.secrets.iter().filter(|id| !kept.contains(id)) {
            let missing =
                || DomainError::not_found("credential secret is unavailable in this scope");
            let secret = tx
                .lock(KIND_SECRET, &id.encode())
                .await?
                .filter(|r| r.org_id == row.org_id)
                .ok_or_else(missing)?;
            let owner = Owner::of(&secret)?;
            match (self.project, owner.kind) {
                (None, SecretOwnerKind::Org) => {}
                (Some(pid), SecretOwnerKind::Project) if owner.project == Some(pid) => {}
                (Some(_), SecretOwnerKind::Org) => {
                    let grants = tx
                        .list(
                            KIND_SECRET_GRANT,
                            ResourceFilter {
                                parent_id: Some(&secret.id),
                                ..scope
                            },
                        )
                        .await?;
                    if !granted_ids(grants).contains(&secret.id) {
                        return Err(missing());
                    }
                }
                _ => return Err(missing()),
            }
            if matches!(
                row.kind.as_str(),
                KIND_EVENT_WEBHOOK | KIND_OTEL_EXPORTER | KIND_MACHINE_POOL
            ) && secret.payload["kind"] != "generic"
            {
                return Err(DomainError::validation(
                    "this credential requires a generic secret",
                ));
            }
        }
        Ok(())
    }
}

impl SecretSkillMemoryService {
    /// Persist a validated pool, webhook, exporter or integration after
    /// checking its exact previous snapshot and all live credential links.
    pub async fn save_credential_consumer(
        &self,
        ctx: &AuthContext,
        prior: Option<&StoredResource>,
        row: &StoredResource,
    ) -> DomainResult<()> {
        self.save_credential_consumer_with_secret(ctx, prior, row, None)
            .await
    }

    pub(crate) async fn save_credential_consumer_with_secret(
        &self,
        ctx: &AuthContext,
        prior: Option<&StoredResource>,
        row: &StoredResource,
        inline: Option<&super::secrets::PreparedSecret>,
    ) -> DomainResult<()> {
        let consumer = Consumer::from_row(row)?;
        if let Some(key) = match row.kind.as_str() {
            KIND_EVENT_WEBHOOK => Some("url"),
            KIND_OTEL_EXPORTER => Some("endpoint_url"),
            _ => None,
        } {
            let url = self
                .deps
                .config
                .ssrf_policy
                .validate_endpoint_url(row.payload[key].as_str().unwrap_or_default(), &row.kind)?;
            if url.as_str().len() > 2048 {
                return Err(DomainError::validation(
                    "delivery URL must be at most 2048 encoded bytes",
                ));
            }
        }
        let mut tx = match consumer.project {
            Some(pid) => {
                self.auth
                    .project_write(ctx, consumer.org, pid, Action::ProjectManage)
                    .await?
                    .0
            }
            None => {
                self.auth
                    .org_write(ctx, consumer.org, Action::MachineManage)
                    .await?
                    .0
            }
        };
        if let Some(secret) = inline {
            let project = consumer
                .project
                .ok_or_else(|| DomainError::internal("missing integration project"))?;
            if row.kind != KIND_INTEGRATION
                || secret.meta.org_id != consumer.org
                || secret.meta.owner_kind != SecretOwnerKind::Project
                || secret.meta.owner_project_id != Some(project)
                || consumer.secrets.as_slice() != [secret.meta.id]
            {
                return Err(DomainError::internal(
                    "inconsistent inline integration credential",
                ));
            }
            // The locked, live ProjectManage role includes ProjectSecretsManage.
            ctx.require_project(consumer.org, project, Action::ProjectSecretsManage)?;
            secret.stage(&mut *tx).await?;
        }
        consumer.validate(&mut *tx, prior, row).await?;
        if let Some(prior) = prior {
            // Provider resource IDs are scoped to a provider endpoint and
            // account. Never redirect later cleanup to another account.
            if row.kind == KIND_MACHINE_POOL
                && ["provider", "provider_config", "provider_auth_secret_id"]
                    .iter()
                    .any(|key| prior.payload[*key] != row.payload[*key])
            {
                tx.lock(KIND_MACHINE_POOL, &row.id)
                    .await?
                    .ok_or_else(|| DomainError::not_found("machine pool not found"))?;
                let filter = ResourceFilter {
                    org_id: row.org_id.as_deref(),
                    parent_id: Some(&row.id),
                    ..Default::default()
                };
                if !tx.list(KIND_MACHINE, filter).await?.is_empty() {
                    return Err(DomainError::conflict(
                        "delete the pool's machines before changing its provider configuration",
                    ));
                }
            }
            tx.replace(prior, row).await?;
        } else {
            tx.insert(row).await?;
        }
        self.commit_created_secret(ctx, tx, inline).await
    }
}

fn duplicate_destination(a: &StoredResource, b: &StoredResource) -> bool {
    let same_url = |key: &str| {
        let parsed = |r: &StoredResource| {
            r.payload[key]
                .as_str()
                .and_then(|s| url::Url::parse(s).ok())
        };
        parsed(a) == parsed(b)
    };
    match a.kind.as_str() {
        KIND_INTEGRATION => a.name == b.name,
        KIND_OTEL_EXPORTER => same_url("endpoint_url"),
        KIND_EVENT_WEBHOOK => {
            same_url("url")
                && ["scope_type", "agent_profile_id", "agent_id"]
                    .iter()
                    .all(|k| a.payload[*k] == b.payload[*k])
        }
        _ => false,
    }
}
