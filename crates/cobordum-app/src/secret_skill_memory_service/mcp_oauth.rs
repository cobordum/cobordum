//! Credential ownership and atomic completion of a claimed MCP exchange.
use super::*;

pub const KIND_MCP_OAUTH_FLOW: &str = "mcp_oauth_flow";

impl OwnerInput {
    pub fn from_claim(row: &StoredResource) -> DomainResult<Self> {
        row.payload
            .get("owner")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|_| DomainError::internal("corrupt MCP OAuth owner"))
            .map(|owner| owner.unwrap_or(Self::User {}))
    }

    pub fn check(
        &self,
        ctx: &AuthContext,
        org: PublicId,
    ) -> DomainResult<(SecretOwnerKind, Option<PublicId>)> {
        let (kind, project) = self.parts()?;
        match project {
            Some(id) => ctx.require_project(org, id, Action::ProjectSecretsManage)?,
            None if kind == SecretOwnerKind::User => ctx.require_user()?,
            None => ctx.require_org(org, Action::OrgSecretsManage)?,
        }
        Ok((kind, project))
    }
}

impl SecretSkillMemoryService {
    /// The external token exchange is complete. Commit the encrypted version
    /// and the exact claimed flow together. A lost claim rolls back both rows.
    pub async fn complete_mcp_oauth(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        claim: &StoredResource,
        payload: BTreeMap<String, String>,
    ) -> DomainResult<SecretMetadata> {
        use serde_json::{Value, json};
        ctx.require_user()?;
        let corrupt = || DomainError::internal("inconsistent MCP OAuth claim");
        if claim.kind != KIND_MCP_OAUTH_FLOW
            || claim.state.as_deref() != Some("exchanging")
            || claim.parent_id.as_deref() != Some(&ctx.principal_id.encode())
            || claim.org_id.as_deref() != Some(&org.encode())
            || claim.payload["flow_id"] != claim.id
            || claim.payload["org_id"] != org.encode()
            || claim.payload["user_id"] != ctx.principal_id.encode()
        {
            return Err(corrupt());
        }
        let (owner_kind, project) = McpOwner::from_claim(claim)?.check(ctx, org)?;
        let name = claim.payload["secret_name"].as_str().ok_or_else(corrupt)?;
        let url = claim.payload["mcp_server_url"]
            .as_str()
            .ok_or_else(corrupt)?;
        if payload.get("mcp_url").map(String::as_str) != Some(url) {
            return Err(corrupt());
        }
        let mut metadata = claim.payload["metadata"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        // The flow row below, never caller-controlled metadata, identifies
        // the created secret. The URL also remains in the encrypted payload.
        if url.chars().count() <= 512 {
            metadata.insert("mcp_url".into(), json!(url));
        }
        let secret = self.prepare_secret(
            ctx,
            org,
            name,
            SecretKind::OauthTokenSet,
            owner_kind,
            project,
            payload,
            Value::Object(metadata),
        )?;
        let mut tx = self
            .owner_write(ctx, org, secret.owner, KIND_SECRET)
            .await?;
        secret.stage(&mut *tx).await?;
        let mut completed = claim.clone();
        completed.state = Some("completed".into());
        completed.updated_at = self.deps.clock.now();
        completed.payload["secret_id"] = json!(secret.meta.id);
        completed.payload["completed_at"] = json!(completed.updated_at.to_rfc3339());
        tx.replace(claim, &completed).await?;
        tx.commit().await?;
        self.audit_created_secret(ctx, &secret.meta).await;
        Ok(secret.meta)
    }
}
