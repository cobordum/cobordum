use super::*;

/// OAuth consent follows the token through extraction so userinfo can omit
/// email claims that the client did not request.
#[derive(Debug, Clone, Copy, Default)]
pub struct OAuthScope {
    pub email: bool,
    openid: bool,
    mcp: bool,
}

impl OAuthScope {
    pub fn parse(raw: &str) -> DomainResult<Self> {
        let mut scope = Self::default();
        for word in raw.split_ascii_whitespace() {
            match word {
                "openid" => scope.openid = true,
                "email" => scope.email = true,
                "mcp" => scope.mcp = true,
                _ => return Err(DomainError::validation("unsupported OAuth scope")),
            }
        }
        if !scope.openid && !scope.mcp {
            return Err(DomainError::validation(
                "OAuth scope must include openid or mcp",
            ));
        }
        Ok(scope)
    }

    fn allows(self, path: &str) -> bool {
        (self.mcp && (path == "/mcp" || path.starts_with("/mcp/")))
            || (self.openid && path == "/api/auth/userinfo")
    }
}

/// The stored row behind an authenticated request. It never holds the bearer
/// or session token itself, so it can travel into a long-lived task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRef {
    kind: &'static str,
    id: String,
}

impl CredentialRef {
    pub fn daemon_token_id(&self) -> Option<&str> {
        (self.kind == KIND_DAEMON_TOKEN).then_some(self.id.as_str())
    }
}

fn invalid_token() -> DomainError {
    DomainError::unauthorized("invalid or revoked token")
}

fn user_id(row: &StoredResource) -> DomainResult<PublicId> {
    let parent = row.parent_id.as_deref().ok_or_else(invalid_token)?;
    if row.payload["user_id"] != parent {
        return Err(invalid_token());
    }
    PublicId::parse(IdKind::User, parent).map_err(|_| invalid_token())
}

impl AuthOrgService {
    /// Expiry is exclusive. Malformed or missing expiry on a time-limited
    /// token must never turn it into a permanent credential.
    pub(super) fn expired(&self, rec: &StoredResource) -> bool {
        rec.payload["expires_at"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .is_none_or(|expires| expires <= self.deps.clock.now())
    }

    pub async fn authenticate_bearer(&self, raw: &str, path: &str) -> DomainResult<AuthContext> {
        self.authenticate_bearer_scoped(raw, path)
            .await
            .map(|(ctx, _, _)| ctx)
    }

    pub async fn authenticate_bearer_scoped(
        &self,
        raw: &str,
        path: &str,
    ) -> DomainResult<(AuthContext, Option<OAuthScope>, CredentialRef)> {
        let parsed = parse_bearer_token(raw)?;
        let kind = match parsed.kind {
            BearerTokenKind::Oauth => KIND_OAUTH_TOKEN,
            BearerTokenKind::Org => KIND_ORG_API_KEY,
            BearerTokenKind::Pat => KIND_PAT,
            BearerTokenKind::Daemon => {
                if !path.starts_with("/api/v1/daemon/") {
                    return Err(DomainError::forbidden(
                        "daemon tokens require a daemon endpoint",
                    ));
                }
                KIND_DAEMON_TOKEN
            }
        };
        let row = self
            .deps
            .resources
            .find_by_name(kind, None, None, &parsed.sha256_hash_hex)
            .await?
            .filter(|r| r.state.as_deref() == Some("active") && r.payload["revoked_at"].is_null())
            .ok_or_else(invalid_token)?;
        let mut auth_scope = None;
        let (principal, id) = match parsed.kind {
            BearerTokenKind::Oauth => {
                if self.expired(&row) {
                    return Err(invalid_token());
                }
                let scope =
                    OAuthScope::parse(row.payload["scope"].as_str().ok_or_else(invalid_token)?)
                        .map_err(|_| invalid_token())?;
                if !scope.allows(path) {
                    return Err(DomainError::forbidden(
                        "OAuth scope does not grant this endpoint",
                    ));
                }
                auth_scope = Some(scope);
                (PrincipalKind::User, user_id(&row)?)
            }
            BearerTokenKind::Pat => {
                let pat: PersonalAccessToken = deserialize(&row).map_err(|_| invalid_token())?;
                if pat.id.encode() != row.id || pat.revoked_at.is_some() {
                    return Err(invalid_token());
                }
                (PrincipalKind::User, user_id(&row)?)
            }
            BearerTokenKind::Org => (
                PrincipalKind::OrgApiKey,
                PublicId::parse(IdKind::OrgApiKey, &row.id).map_err(|_| invalid_token())?,
            ),
            BearerTokenKind::Daemon => {
                let machine = row.parent_id.as_deref().ok_or_else(invalid_token)?;
                let org = row.org_id.as_deref().ok_or_else(invalid_token)?;
                if row.payload["machine_id"] != machine
                    || !self
                        .deps
                        .resources
                        .get(crate::platform_service::KIND_MACHINE, machine)
                        .await?
                        .is_some_and(|m| {
                            m.org_id == row.org_id
                                && !matches!(m.state.as_deref(), Some("deleted" | "deleting"))
                        })
                    || self.deps.resources.get(KIND_ORG, org).await?.is_none()
                {
                    return Err(invalid_token());
                }
                (
                    PrincipalKind::MachineDaemon,
                    PublicId::parse(IdKind::Machine, machine).map_err(|_| invalid_token())?,
                )
            }
        };
        let ctx = self.build_auth_context(principal, id, false).await?;
        if principal != PrincipalKind::MachineDaemon {
            // A stale last-use write must never resurrect a revoked token,
            // overwrite a role change, or undo a concurrent key rename.
            let mut used = row.clone();
            used.updated_at = self.deps.clock.now();
            used.payload["last_used_at"] = serialize(&used.updated_at)?;
            let changed = self
                .deps
                .resources
                .compare_and_write(vec![(Some(row.clone()), used)])
                .await?;
            if !changed
                && !self
                    .deps
                    .resources
                    .get(kind, &row.id)
                    .await?
                    .is_some_and(|r| {
                        r.state.as_deref() == Some("active")
                            && r.name == row.name
                            && r.parent_id == row.parent_id
                            && r.org_id == row.org_id
                            && r.payload["revoked_at"].is_null()
                            && r.payload["role"] == row.payload["role"]
                            && r.payload["scope"] == row.payload["scope"]
                            && r.payload["expires_at"] == row.payload["expires_at"]
                    })
            {
                return Err(invalid_token());
            }
        }
        Ok((ctx, auth_scope, CredentialRef { kind, id: row.id }))
    }

    /// Repeat the authentication of a request that is still being served.
    /// `Unauthorized` means that access was withdrawn. Any other error says
    /// nothing about the caller, so retry it.
    pub async fn reauthenticate(
        &self,
        ctx: &AuthContext,
        credential: &CredentialRef,
    ) -> DomainResult<AuthContext> {
        let principal = ctx.principal_id.encode();
        let timed = matches!(credential.kind, KIND_SESSION | KIND_OAUTH_TOKEN);
        self.deps
            .resources
            .get(credential.kind, &credential.id)
            .await?
            .filter(|r| {
                r.state.as_deref() == Some("active")
                    && r.payload["revoked_at"].is_null()
                    && (r.id == principal || r.parent_id.as_ref() == Some(&principal))
                    && !(timed && self.expired(r))
            })
            .ok_or_else(invalid_token)?;
        self.build_auth_context(
            ctx.principal_kind,
            ctx.principal_id,
            ctx.has_browser_session,
        )
        .await
    }

    pub async fn authenticate_session(
        &self,
        token: &str,
        csrf: Option<&str>,
        mutating: bool,
    ) -> DomainResult<AuthContext> {
        self.authenticate_session_scoped(token, csrf, mutating)
            .await
            .map(|(ctx, _)| ctx)
    }

    pub async fn authenticate_session_scoped(
        &self,
        token: &str,
        csrf: Option<&str>,
        mutating: bool,
    ) -> DomainResult<(AuthContext, CredentialRef)> {
        let row = self
            .deps
            .resources
            .get(KIND_SESSION, &hash_token_sha256(token))
            .await?
            .filter(|r| {
                r.state.as_deref() == Some("active")
                    && r.payload["revoked_at"].is_null()
                    && !self.expired(r)
            })
            .ok_or_else(|| DomainError::unauthorized("invalid or expired browser session"))?;
        if mutating {
            let mismatch = || {
                DomainError::new(
                    cobordum_domain::error::ErrorCode::CsrfCheckFailed,
                    "CSRF token mismatch",
                )
            };
            let expected = row.payload["csrf_token_hash"]
                .as_str()
                .ok_or_else(mismatch)?;
            let provided = csrf
                .filter(|value| !value.is_empty())
                .ok_or_else(mismatch)?;
            if !bool::from(
                expected
                    .as_bytes()
                    .ct_eq(hash_token_sha256(provided).as_bytes()),
            ) {
                return Err(mismatch());
            }
        }
        let ctx = self
            .build_auth_context(PrincipalKind::User, user_id(&row)?, true)
            .await?;
        let credential = CredentialRef {
            kind: KIND_SESSION,
            id: row.id,
        };
        Ok((ctx, credential))
    }

    pub async fn build_auth_context(
        &self,
        principal_kind: PrincipalKind,
        principal_id: PublicId,
        has_browser_session: bool,
    ) -> DomainResult<AuthContext> {
        let pid = principal_id.encode();
        let mut ctx = AuthContext {
            principal_kind,
            principal_id,
            has_browser_session: has_browser_session && principal_kind == PrincipalKind::User,
            org_roles: HashMap::new(),
            project_roles: HashMap::new(),
        };
        let key = match (principal_kind, principal_id.kind()) {
            (PrincipalKind::User, IdKind::User) => {
                self.deps
                    .resources
                    .get(KIND_USER, &pid)
                    .await?
                    .filter(|r| r.state.as_deref() == Some("active") && r.payload["id"] == pid)
                    .ok_or_else(|| DomainError::unauthorized("user account is deactivated"))?;
                None
            }
            (PrincipalKind::OrgApiKey, IdKind::OrgApiKey) => {
                let row = self
                    .deps
                    .resources
                    .get(KIND_ORG_API_KEY, &pid)
                    .await?
                    .filter(|r| r.state.as_deref() == Some("active"))
                    .ok_or_else(invalid_token)?;
                let key: OrgApiKey = deserialize(&row).map_err(|_| invalid_token())?;
                if key.id != principal_id
                    || key.revoked_at.is_some()
                    || key.role == OrgRole::Owner
                    || row.org_id.as_deref() != Some(&key.org_id.encode())
                {
                    return Err(invalid_token());
                }
                Some(key)
            }
            (PrincipalKind::MachineDaemon, IdKind::Machine) => return Ok(ctx),
            _ => return Err(invalid_token()),
        };
        let orgs = self
            .deps
            .resources
            .list(KIND_ORG_MEMBER, None, None, Some(&pid), false)
            .await?;
        for row in orgs {
            if let Some(oid_s) = row.org_id.as_deref()
                && let Ok(oid) = PublicId::parse(IdKind::Organization, oid_s)
                && row.state.as_deref() == Some("active")
                && row.id == format!("{oid}:{pid}")
                && let Ok(role) = serde_json::from_value::<OrgRole>(row.payload["role"].clone())
                && match &key {
                    Some(k) => k.org_id == oid && k.role == role,
                    None => {
                        membership::member(&row, oid).is_some_and(|m| m.user_id == principal_id)
                    }
                }
                && self
                    .deps
                    .resources
                    .get(KIND_ORG, oid_s)
                    .await?
                    .is_some_and(|r| r.state.as_deref() == Some("active"))
            {
                ctx.org_roles.insert(oid, role);
            }
        }
        if key.is_some() && ctx.org_roles.is_empty() {
            return Err(invalid_token());
        }
        let grants = self
            .deps
            .resources
            .list(KIND_PROJECT_MEMBER, None, None, Some(&pid), false)
            .await?;
        for row in grants {
            if let (Some(oid_s), Some(proj_s)) = (row.org_id.as_deref(), row.project_id.as_deref())
                && let (Ok(org), Ok(project)) = (
                    PublicId::parse(IdKind::Organization, oid_s),
                    PublicId::parse(IdKind::Project, proj_s),
                )
                && ctx.org_roles.contains_key(&org)
                && row.id == format!("{project}:{pid}")
                && row.state.as_deref() == Some("active")
                && let Ok(role) = serde_json::from_value::<ProjectRole>(row.payload["role"].clone())
                && self
                    .deps
                    .resources
                    .get(KIND_PROJECT, proj_s)
                    .await?
                    .is_some_and(|r| r.org_id == row.org_id && r.state.as_deref() == Some("active"))
            {
                ctx.project_roles.insert((org, project), role);
            }
        }
        Ok(ctx)
    }
}
