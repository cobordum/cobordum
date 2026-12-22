//! Outbound MCP registry and project-scoped discovery.
use super::*;
use cobordum_app::secret_skill_memory_service::{KIND_MCP_OAUTH_FLOW, McpOwner};
use cobordum_domain::agent_config::McpAuthConfig;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub(super) struct McpSearchQuery {
    q: Option<String>,
    remote_url: Option<String>,
    offset: Option<usize>,
    cursor: Option<String>,
}

fn normalized_remote(raw: &str) -> String {
    let lower = raw.trim().trim_end_matches('/').to_ascii_lowercase();
    lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower)
        .to_owned()
}

pub(super) async fn list_mcp_registry_servers(
    State(app): State<Application>,
    Query(query): Query<McpSearchQuery>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    if query.q.as_ref().is_some_and(|q| q.chars().count() > 200)
        || query
            .remote_url
            .as_ref()
            .is_some_and(|url| url.len() > 2048)
        || (query.offset.is_some() && query.cursor.is_some())
    {
        return Err(DomainError::validation("invalid MCP registry filters").into());
    }
    let remote = query.remote_url.as_deref().map(normalized_remote);
    let entries = app
        .deps
        .mcp_registry
        .search(query.q.as_deref(), usize::MAX, 0)
        .into_iter()
        .filter(|entry| {
            remote
                .as_ref()
                .is_none_or(|url| *url == normalized_remote(&entry.remote_url))
        })
        .enumerate()
        .skip(query.offset.unwrap_or_default())
        .collect();
    let scope = json!(["mcp-registry", query.q, remote]).to_string();
    let (page, next) = page.take(&scope, entries, |(index, _)| *index, false)?;
    let servers: Vec<_> = page.into_iter().map(|(_, entry)| entry).collect();
    let data: Vec<_> = servers
        .iter()
        .map(|entry| {
            json!({
                "name":entry.name, "title":entry.title, "description":entry.description,
                "status":"active","icons":[],
                "remotes":[{"type":"streamable-http","url":entry.remote_url}]
            })
        })
        .collect();
    Ok(Json(
        json!({"data":data, "next_cursor":next, "servers":servers}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DiscoverMcpReq {
    url: String,
    auth: Option<DiscoveryAuth>,
    auth_secret_id: Option<String>,
    auth_header: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum DiscoveryAuth {
    None {},
    Bearer { secret_id: String },
    Oauth { secret_id: String },
}

pub(super) async fn discover_mcp_server_tools(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, project_id)): Path<(String, String)>,
    Json(req): Json<DiscoverMcpReq>,
) -> ApiResult<Json<Value>> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    let pid = PublicId::parse(IdKind::Project, &project_id)?;
    ctx.require_project(oid, pid, Action::ProjectRead)?;
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&req.url, "mcp_server")?;
    if [
        req.auth.is_some(),
        req.auth_secret_id.is_some(),
        req.auth_header.is_some(),
    ]
    .into_iter()
    .filter(|v| *v)
    .count()
        > 1
    {
        return Err(DomainError::validation("choose one MCP authentication source").into());
    }

    // Existing callers may supply a raw header or an untyped project secret ID.
    let auth = match req.auth {
        Some(DiscoveryAuth::None {}) | None if req.auth_secret_id.is_none() => None,
        Some(DiscoveryAuth::Bearer { secret_id }) => Some(("bearer", secret_id)),
        Some(DiscoveryAuth::Oauth { secret_id }) => Some(("oauth", secret_id)),
        _ => {
            ctx.require_project(oid, pid, Action::ProjectManage)?;
            let id = PublicId::parse(
                IdKind::Secret,
                req.auth_secret_id.as_deref().unwrap_or_default(),
            )?;
            let metadata = app
                .secret_skill_memory
                .verify_project_secret_access(oid, pid, id)
                .await?;
            let mode = match metadata.kind {
                SecretKind::Generic => "bearer",
                SecretKind::OauthTokenSet => "oauth",
                _ => return Err(DomainError::validation("unsupported MCP secret kind").into()),
            };
            Some((mode, id.encode()))
        }
    };
    let result = if let Some(raw) = req.auth_header {
        if raw.trim().is_empty() || HeaderValue::from_str(&raw).is_err() {
            return Err(DomainError::validation("invalid MCP auth_header").into());
        }
        app.deps
            .mcp_client
            .discover_server(&req.url, Some(&raw))
            .await?
    } else {
        let config = auth.map(|(mode, secret_id)| McpAuthConfig {
            auth_type: mode.to_owned(),
            secret_id,
            service: None,
            region: None,
        });
        app.agent_runtime
            .preview_mcp_server(&ctx, oid, pid, &req.url, config.as_ref())
            .await?
    };
    Ok(Json(json!(result)))
}

async fn claim_mcp_flow(
    app: &Application,
    rec: &mut StoredResource,
    next: &str,
) -> DomainResult<()> {
    let pending = rec.clone();
    rec.state = Some(next.to_owned());
    rec.updated_at = app.deps.clock.now();
    if let Some(obj) = rec.payload.as_object_mut() {
        obj.remove("code_verifier");
    }
    if !app
        .deps
        .resources
        .compare_and_write(vec![(Some(pending), rec.clone())])
        .await?
    {
        return Err(DomainError::conflict("MCP OAuth flow already consumed"));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartMcpOauthReq {
    #[serde(alias = "mcp_url")]
    mcp_server_url: String,
    #[serde(alias = "name")]
    secret_name: String,
    owner: Option<McpOwner>,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
}

pub(super) async fn start_mcp_oauth(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    Json(req): Json<StartMcpOauthReq>,
) -> ApiResult<impl IntoResponse> {
    let oid = PublicId::parse(IdKind::Organization, &org_id)?;
    ctx.require_user()?;
    ctx.require_org(oid, Action::OrgRead)?;

    let owner = req.owner.unwrap_or(McpOwner::User {});
    owner.check(&ctx, oid)?;
    if req.metadata.len() > 15
        || req.metadata.contains_key("mcp_url")
        || req.metadata.iter().any(|(key, value)| {
            key.is_empty() || key.chars().count() > 64 || value.chars().count() > 512
        })
    {
        return Err(DomainError::validation("invalid MCP OAuth metadata").into());
    }
    let secret_name = cobordum_domain::identity::resource_name(&req.secret_name)?;
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&req.mcp_server_url, "mcp_oauth")?;
    if let Some(ref auth_ep) = req.authorization_endpoint {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(auth_ep, "mcp_oauth_authorize")?;
    }
    let resolved_token_endpoint = if let Some(ref tok_ep) = req.token_endpoint {
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(tok_ep, "mcp_oauth_token")?;
        tok_ep.clone()
    } else {
        let mut parsed = url::Url::parse(&req.mcp_server_url)
            .map_err(|_| DomainError::validation("invalid mcp_server_url"))?;
        parsed.set_path("/token");
        parsed.set_query(None);
        let derived = parsed.to_string();
        app.deps
            .config
            .ssrf_policy
            .validate_endpoint_url(&derived, "mcp_oauth_token")?;
        derived
    };

    let now = app.deps.clock.now();
    let expires_at = now + chrono::Duration::minutes(10);
    let flow_id = PublicId::new(IdKind::McpOauthFlow);
    let state_nonce = hex::encode(app.deps.ids.random_bytes(24));
    let state_hash = hash_token_sha256(&state_nonce);
    let code_verifier = B64URL.encode(app.deps.ids.random_bytes(32));
    let code_challenge = B64URL.encode(Sha256::digest(code_verifier.as_bytes()));

    let iss = &app.deps.config.public_url;
    let redirect_uri = format!("{iss}/api/mcp-oauth/callback");
    let client_id = req
        .client_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{iss}/.well-known/oauth-client.json"));

    let base_auth_url = if let Some(ref auth_ep) = req.authorization_endpoint {
        auth_ep.clone()
    } else {
        let mut parsed = url::Url::parse(&req.mcp_server_url)
            .map_err(|_| DomainError::validation("invalid mcp_server_url"))?;
        parsed.set_path("/authorize");
        parsed.set_query(None);
        parsed.to_string()
    };
    let mut auth_url = url::Url::parse(&base_auth_url)
        .map_err(|_| DomainError::validation("invalid authorization_endpoint"))?;
    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", &client_id);
        qp.append_pair("redirect_uri", &redirect_uri);
        qp.append_pair("state", &state_nonce);
        qp.append_pair("code_challenge", &code_challenge);
        qp.append_pair("resource", &req.mcp_server_url);
        qp.append_pair("code_challenge_method", "S256");
        if !req.scopes.is_empty() {
            qp.append_pair("scope", &req.scopes.join(" "));
        }
    }

    app.deps
        .resources
        .upsert(StoredResource {
            id: flow_id.encode(),
            org_id: Some(oid.encode()),
            project_id: None,
            parent_id: Some(ctx.principal_id.encode()),
            kind: KIND_MCP_OAUTH_FLOW.to_owned(),
            name: Some(state_hash),
            state: Some("pending".to_owned()),
            payload: serde_json::json!({
                "flow_id": flow_id.encode(),
                "org_id": oid.encode(),
                "user_id": ctx.principal_id.encode(),
                "owner":owner,
                "metadata":req.metadata,
                "mcp_server_url": req.mcp_server_url,
                "secret_name": secret_name,
                "scopes": req.scopes,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "token_endpoint": resolved_token_endpoint,
                "code_verifier": code_verifier,
                "code_challenge": code_challenge,
                "expires_at": expires_at.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

    let _ = app
        .audit
        .record(
            Some(oid),
            None,
            Some(ctx.principal_id),
            AuditCategory::Secret,
            "secret.mcp_oauth_started",
            Some(flow_id.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            serde_json::json!({"mcp_server_url": req.mcp_server_url, "secret_name": secret_name}),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "flow_id": flow_id.encode(),
            "state": state_nonce,
            "authorization_url": auth_url.as_str(),
            "redirect_uri": redirect_uri,
            "expires_at": expires_at.to_rfc3339(),
        })),
    ))
}

#[derive(Deserialize)]
pub(super) struct McpOauthCallbackQuery {
    state: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

pub(super) async fn mcp_oauth_callback(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Query(q): Query<McpOauthCallbackQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    ctx.require_user()?;
    let state_hash = hash_token_sha256(q.state.trim());
    let mut rec = app
        .deps
        .resources
        .find_by_name(KIND_MCP_OAUTH_FLOW, None, None, &state_hash)
        .await?
        .ok_or_else(|| DomainError::unauthorized("invalid or unknown MCP OAuth state"))?;

    if rec.parent_id.as_deref() != Some(&ctx.principal_id.encode()) {
        return Err(ApiError(DomainError::forbidden(
            "MCP OAuth flow belongs to another user",
        )));
    }

    if rec.state.as_deref() != Some("pending") {
        return Err(ApiError(DomainError::conflict(
            "MCP OAuth flow has already been finalized",
        )));
    }

    let expires = rec.payload["expires_at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or_else(|| DomainError::internal("corrupt MCP OAuth expiration"))?;
    if expires <= app.deps.clock.now() {
        claim_mcp_flow(&app, &mut rec, "expired").await?;
        return Err(DomainError::new(ErrorCode::Gone, "MCP OAuth flow has expired").into());
    }
    if q.error.is_some() {
        claim_mcp_flow(&app, &mut rec, "failed").await?;
        return Err(DomainError::validation("MCP OAuth authorization failed").into());
    }

    let code = q
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DomainError::validation("authorization code query parameter is required"))?;

    let stored_verifier = rec
        .payload
        .get("code_verifier")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let stored_challenge = rec
        .payload
        .get("code_challenge")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();

    if stored_verifier.is_empty() || stored_challenge.is_empty() {
        return Err(ApiError(DomainError::unauthorized(
            "corrupt PKCE state in MCP OAuth flow",
        )));
    }
    let computed_challenge = B64URL.encode(Sha256::digest(stored_verifier.as_bytes()));
    if computed_challenge.len() != stored_challenge.len()
        || !bool::from(
            computed_challenge
                .as_bytes()
                .ct_eq(stored_challenge.as_bytes()),
        )
    {
        return Err(ApiError(DomainError::unauthorized(
            "MCP OAuth PKCE code_verifier check failed",
        )));
    }

    let org_id_str = rec
        .org_id
        .as_deref()
        .ok_or_else(|| DomainError::internal("corrupt MCP OAuth flow org_id"))?;
    let oid = PublicId::parse(IdKind::Organization, org_id_str)?;

    ctx.require_org(oid, Action::OrgRead)?;
    McpOwner::from_claim(&rec)?.check(&ctx, oid)?;
    let mcp_server_url = rec
        .payload
        .get("mcp_server_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let redirect_uri = rec
        .payload
        .get("redirect_uri")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let client_id = rec
        .payload
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let token_endpoint = rec
        .payload
        .get("token_endpoint")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            DomainError::validation("MCP OAuth flow requires a configured token_endpoint")
        })?;
    let scopes: Vec<String> = rec
        .payload
        .get("scopes")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    // Perform real server-to-server authorization_code + PKCE code_verifier token exchange
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&token_endpoint, "mcp_oauth_token_endpoint")?;
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&mcp_server_url, "mcp_oauth")?;
    let form_params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", client_id.as_str()),
        ("code_verifier", stored_verifier.as_str()),
        ("resource", mcp_server_url.as_str()),
    ];
    // A code must be consumed once, even if callbacks race or a remote
    // timeout leaves the exchange outcome unknown.
    claim_mcp_flow(&app, &mut rec, "exchanging").await?;
    let exchange = async {
        let tok_json = app
            .deps
            .mcp_client
            .exchange_authorization_code(&token_endpoint, &form_params)
            .await?;
        let final_access_token = tok_json
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "MCP OAuth token endpoint did not return an access_token",
                )
            })?;
        let refresh_token = tok_json
            .get("refresh_token")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
        let token_type = tok_json
            .get("token_type")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);

        let mut payload = BTreeMap::new();
        payload.insert("access_token".to_owned(), final_access_token);
        if let Some(value) = tok_json.get("expires_in") {
            let invalid = || {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "invalid upstream access token lifetime",
                )
            };
            let seconds = value
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(invalid)?;
            cobordum_domain::secret::set_access_token_expiry(
                &mut payload,
                app.deps.clock.now(),
                seconds,
            )
            .map_err(|_| invalid())?;
        }
        if !mcp_server_url.is_empty() {
            payload.insert("mcp_url".to_owned(), mcp_server_url.clone());
        }
        if !scopes.is_empty() {
            payload.insert("scopes".to_owned(), scopes.join(" "));
        }
        if let Some(tt) = token_type {
            payload.insert("token_type".to_owned(), tt);
        }
        if let Some(rt) = refresh_token
            && !client_id.is_empty()
            && !mcp_server_url.is_empty()
        {
            payload.insert("refresh_token".to_owned(), rt);
            payload.insert("token_endpoint".to_owned(), token_endpoint);
            payload.insert("client_id".to_owned(), client_id.clone());
            payload.insert("resource".to_owned(), mcp_server_url.clone());
        }

        app.secret_skill_memory
            .complete_mcp_oauth(&ctx, oid, &rec, payload)
            .await
    }
    .await;
    let secret = match exchange {
        Ok(secret) => secret,
        Err(error) => {
            let claim = rec.clone();
            rec.state = Some("failed".to_owned());
            rec.updated_at = app.deps.clock.now();
            app.deps
                .resources
                .compare_and_write(vec![(Some(claim), rec)])
                .await?;
            return Err(error.into());
        }
    };
    let flow_id = rec.id;
    Ok(Json(serde_json::json!({
        "status": "completed",
        "flow_id": flow_id,
        "secret": secret,
    })))
}
