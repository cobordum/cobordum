//! Runtime boundary for web and remote MCP tools.
use super::*;
use cobordum_domain::agent_config::McpAuthConfig;
use cobordum_domain::secret::{SecretKind, SecretMetadata};
use cobordum_ports::mcp::McpDiscovery;
use serde_json::{Value, json};

type ExternalResult = (String, Option<Value>, TaintLevel);

impl AgentRuntimeService {
    /// Advertise explicit overrides even when the server does not implement
    /// discovery. Use the same filter for immediate and deferred listings.
    pub(super) async fn mcp_specs(
        &self,
        agent: &AgentRecord,
        key: &str,
        server: &McpServerConfig,
        deferred: bool,
    ) -> (Vec<ModelToolSpec>, TaintLevel) {
        if !server.has_enabled_tools(deferred) {
            return (Vec::new(), TaintLevel::Trusted);
        }
        let mut available = BTreeMap::new();
        let mut taint = TaintLevel::Trusted;
        match self
            .discover_mcp_server_tools(agent.org_id, agent.project_id, server)
            .await
        {
            Ok(discovered) => {
                for tool in discovered {
                    if !server.tool_enabled(&tool.name)
                        || server.tool_deferred(&tool.name) != deferred
                    {
                        continue;
                    }
                    let name = format!("mcp__{key}__{}", tool.name);
                    let spec = ModelToolSpec {
                        name: name.clone(),
                        description: tool.description.unwrap_or_default(),
                        input_schema: tool.input_schema,
                    };
                    if let Some((safe, observed)) =
                        checked_spec(&self.deps.config.default_guardrails, spec)
                    {
                        available.insert(name, safe);
                        taint = taint.join(observed);
                    }
                }
            }
            Err(error) => {
                tracing::warn!(server = %key, code = ?error.code, "MCP discovery unavailable")
            }
        }
        for tool in server.tools.keys() {
            if server.tool_enabled(tool) && server.tool_deferred(tool) == deferred {
                let name = format!("mcp__{key}__{tool}");
                available
                    .entry(name.clone())
                    .or_insert_with(|| ModelToolSpec {
                        name,
                        description: format!("Remote MCP tool '{tool}' on server '{key}'"),
                        input_schema: json!({"type":"object"}),
                    });
            }
        }
        (available.into_values().collect(), taint)
    }

    pub(super) async fn model_tool_specs(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
    ) -> (Vec<ModelToolSpec>, TaintLevel) {
        let mut specs = build_model_tool_specs(compiled);
        let mut taint = TaintLevel::Trusted;
        if let Some(servers) = &compiled.definition.mcp {
            for (key, server) in servers {
                let (available, observed) = self.mcp_specs(agent, key, server, false).await;
                specs.extend(available);
                taint = taint.join(observed);
            }
        }
        (specs, taint)
    }

    async fn mcp_secret(
        &self,
        org: PublicId,
        project: PublicId,
        auth: &McpAuthConfig,
    ) -> DomainResult<SecretMetadata> {
        let kind = auth.credential_kind()?;
        let meta = if let Ok(id) = PublicId::parse(IdKind::Secret, &auth.secret_id) {
            self.secret_skill_memory
                .verify_project_secret_access(org, project, id)
                .await?
        } else {
            self.secret_skill_memory
                .find_project_accessible_secret_by_name(org, project, &auth.secret_id)
                .await?
                .ok_or_else(|| DomainError::not_found("MCP secret not accessible to project"))?
        };
        if meta.kind != kind {
            return Err(DomainError::validation(
                "MCP auth does not match the secret kind",
            ));
        }
        Ok(meta)
    }

    pub(super) fn validate_mcp_servers(&self, compiled: &CompiledAgentConfig) -> DomainResult<()> {
        if let Some(servers) = &compiled.definition.mcp {
            for server in servers.values() {
                self.deps
                    .config
                    .ssrf_policy
                    .validate_endpoint_url(&server.url, "mcp_server")?;
            }
        }
        Ok(())
    }

    async fn resolve_mcp_auth_header(
        &self,
        org: PublicId,
        project: PublicId,
        url: &str,
        auth: Option<&McpAuthConfig>,
    ) -> DomainResult<Option<String>> {
        let endpoint = self
            .deps
            .config
            .ssrf_policy
            .validate_endpoint_url(url, "mcp_server")?;
        let Some(auth) = auth else { return Ok(None) };
        let meta = self.mcp_secret(org, project, auth).await?;
        let payload = self
            .secret_skill_memory
            .decrypt_project_accessible_secret(org, project, meta.id)
            .await?;
        mcp_auth_header(meta.kind, &endpoint, &payload).map(Some)
    }

    /// Keep discovery and execution on the same project-scoped credential path.
    pub async fn preview_mcp_server(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        url: &str,
        auth: Option<&McpAuthConfig>,
    ) -> DomainResult<McpDiscovery> {
        ctx.require_project(org, project, Action::ProjectRead)?;
        if auth.is_some() {
            ctx.require_project(org, project, Action::ProjectManage)?;
        }
        let header = self
            .resolve_mcp_auth_header(org, project, url, auth)
            .await?;
        self.deps
            .mcp_client
            .discover_server(url, header.as_deref())
            .await
    }

    pub async fn discover_mcp_server_tools(
        &self,
        org_id: PublicId,
        project_id: PublicId,
        srv: &McpServerConfig,
    ) -> DomainResult<Vec<RemoteMcpTool>> {
        let auth = self
            .resolve_mcp_auth_header(org_id, project_id, &srv.url, srv.auth.as_ref())
            .await?;
        self.deps
            .mcp_client
            .discover_tools(&srv.url, auth.as_deref())
            .await
    }

    /// Drop any pending local transport when the turn is canceled. A remote
    /// server may already have executed a submitted request, so do not retry it.
    pub(super) async fn external_call<T>(
        &self,
        agent: PublicId,
        tool_call: PublicId,
        request: impl Future<Output = DomainResult<T>>,
    ) -> DomainResult<T> {
        tokio::select! {
            biased;
            () = self.tool_canceled(agent, tool_call) => Err(DomainError::conflict("tool call canceled")),
            result = request => result,
        }
    }

    /// The turn signal is immediate, but only its owner has one. An approved
    /// call and a Zone B worker hold no turn lease, so they watch the call.
    async fn tool_canceled(&self, agent: PublicId, tool_call: PublicId) {
        let signal = self
            .cancel_signals
            .lock()
            .await
            .get(&agent)
            .map(|entry| entry.tx.subscribe());
        let signaled = async {
            match signal {
                Some(mut rx) => wait_for_cancel_signal(&mut rx).await,
                None => std::future::pending().await,
            }
        };
        let id = tool_call.encode();
        let settled = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                // A standalone grant has no stored call to watch.
                if let Ok(Some(row)) = self.deps.resources.get(KIND_TOOL_CALL, &id).await
                    && row.state.as_deref() != Some("running")
                {
                    return;
                }
            }
        };
        tokio::select! {
            () = signaled => {}
            () = settled => {}
        }
    }

    pub(super) async fn dispatch_mcp(
        &self,
        agent: &AgentRecord,
        compiled: &CompiledAgentConfig,
        tc: &ToolCallRecord,
    ) -> DomainResult<ExternalResult> {
        let (key, tool) = tc
            .name
            .strip_prefix("mcp__")
            .and_then(|rest| rest.split_once("__"))
            .ok_or_else(|| DomainError::validation("invalid MCP tool name"))?;
        let server = compiled
            .definition
            .mcp
            .as_ref()
            .and_then(|servers| servers.get(key))
            .ok_or_else(|| DomainError::not_found("MCP server not configured"))?;
        // Also enforce per-tool exclusions when an execution grant uses the
        // server wildcard and a different process performs the dispatch.
        if !matches!(
            resolve_mcp_tool_policy(compiled, &tc.name),
            Some((
                true,
                ToolPermissionMode::AlwaysAsk | ToolPermissionMode::AlwaysAllow
            ))
        ) {
            return Err(DomainError::forbidden("MCP tool is not enabled"));
        }
        let auth = self
            .resolve_mcp_auth_header(
                agent.org_id,
                agent.project_id,
                &server.url,
                server.auth.as_ref(),
            )
            .await?;
        let result = self
            .deps
            .mcp_client
            .call_tool(&server.url, auth.as_deref(), tool, tc.input.clone())
            .await?;
        let content = Value::Array(result.content);
        let text = content.to_string();
        if result.is_error {
            // The caller can spill large errors to artifacts before finalizing
            // a tool. Apply outbound policy before passing on remote text.
            let check = evaluate_text_guardrails(
                &self.deps.config.default_guardrails,
                &text,
                TaintLevel::Untrusted,
            );
            let safe = if check.allowed && !check.require_approval {
                check.sanitized_text.unwrap_or(text)
            } else {
                "MCP error blocked by outbound guardrail".to_owned()
            };
            return Err(DomainError::new(ErrorCode::UpstreamUnavailable, safe));
        }
        Ok((text, Some(content), TaintLevel::Untrusted))
    }

    pub(super) async fn dispatch_web(&self, tc: &ToolCallRecord) -> DomainResult<ExternalResult> {
        let policy = &self.deps.config.default_guardrails;
        let web = &self.deps.web_access;
        if tc.name == "web_fetch" {
            #[derive(Deserialize)]
            struct Fetch {
                url: String,
                format: Option<String>,
                timeout_seconds: Option<u64>,
            }
            let req: Fetch = serde_json::from_value(tc.input.clone())
                .map_err(|_| DomainError::validation("invalid web_fetch arguments"))?;
            let format = req.format.as_deref().unwrap_or("markdown");
            let timeout = req.timeout_seconds.unwrap_or(30);
            if !matches!(format, "text" | "markdown") || !(1..=120).contains(&timeout) {
                return Err(DomainError::validation(
                    "invalid web_fetch format or timeout_seconds",
                ));
            }
            let result = web
                .web_fetch_with_policy(&req.url, format, timeout, policy)
                .await?;
            let data = json!(&result);
            return Ok((result.content, Some(data), TaintLevel::Untrusted));
        }
        #[derive(Deserialize)]
        struct Search {
            query: String,
            num_results: Option<usize>,
            recency: Option<String>,
            #[serde(default)]
            domains: Vec<String>,
        }
        let req: Search = serde_json::from_value(tc.input.clone())
            .map_err(|_| DomainError::validation("invalid web_search arguments"))?;
        let count = req.num_results.unwrap_or(5);
        if req.query.trim().is_empty() || !(1..=20).contains(&count) {
            return Err(DomainError::validation(
                "invalid web_search query or num_results",
            ));
        }
        let mut hits = web
            .web_search(&req.query, count, req.recency.as_deref(), &req.domains)
            .await?;
        if policy.restricts_web_domains() {
            hits.retain(|hit| {
                url::Url::parse(&hit.url)
                    .is_ok_and(|url| policy.web_domain_violation(&url).is_none())
            });
        }
        hits.truncate(count);
        let value = json!({"results":hits});
        Ok((value.to_string(), Some(value), TaintLevel::Untrusted))
    }
}

/// Remote descriptions and schemas enter the prompt before any tool result.
fn checked_spec(
    policy: &cobordum_domain::guardrails::GuardrailPolicy,
    spec: ModelToolSpec,
) -> Option<(ModelToolSpec, TaintLevel)> {
    let encoded = serde_json::to_string(&spec).ok()?;
    let result = evaluate_text_guardrails(policy, &encoded, TaintLevel::Trusted);
    if !result.allowed || result.require_approval {
        return None;
    }
    let safe = if let Some(text) = result.sanitized_text {
        let sanitized: ModelToolSpec = serde_json::from_str(&text).ok()?;
        if sanitized.name != spec.name {
            return None;
        }
        sanitized
    } else {
        spec
    };
    Some((safe, result.resulting_taint))
}

fn mcp_auth_header(
    kind: SecretKind,
    endpoint: &url::Url,
    payload: &BTreeMap<String, String>,
) -> DomainResult<String> {
    let invalid = || DomainError::validation("MCP secret contains no usable bearer credential");
    let token = match kind {
        SecretKind::Generic => payload.get("value"),
        SecretKind::OauthTokenSet => {
            for scope in ["mcp_url", "resource"] {
                if let Some(bound) = payload.get(scope)
                    && url::Url::parse(bound).as_ref().ok() != Some(endpoint)
                {
                    return Err(DomainError::forbidden(
                        "MCP OAuth secret belongs to a different endpoint",
                    ));
                }
            }
            if payload
                .get("token_type")
                .is_some_and(|s| !s.eq_ignore_ascii_case("bearer"))
            {
                return Err(invalid());
            }
            payload.get("access_token")
        }
        _ => return Err(invalid()),
    }
    .ok_or_else(invalid)?
    .trim();
    let token = token.strip_prefix("Bearer ").unwrap_or(token).trim();
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid());
    }
    Ok(format!("Bearer {token}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_matching_oauth_endpoint_and_bearer_credential_are_usable() {
        let endpoint = url::Url::parse("https://example.invalid/mcp").unwrap();
        let mut fields = BTreeMap::from([
            ("access_token".to_owned(), "token".to_owned()),
            (
                "mcp_url".to_owned(),
                "https://EXAMPLE.invalid:443/mcp".to_owned(),
            ),
        ]);
        assert_eq!(
            mcp_auth_header(SecretKind::OauthTokenSet, &endpoint, &fields).unwrap(),
            "Bearer token"
        );
        fields.insert(
            "resource".to_owned(),
            "https://example.invalid/other".to_owned(),
        );
        assert!(mcp_auth_header(SecretKind::OauthTokenSet, &endpoint, &fields).is_err());
        assert!(mcp_auth_header(SecretKind::Generic, &endpoint, &fields).is_err());
        assert!(mcp_auth_header(SecretKind::SlackAppCredentials, &endpoint, &fields).is_err());
        fields.insert("value".to_owned(), "Bearer token".to_owned());
        assert_eq!(
            mcp_auth_header(SecretKind::Generic, &endpoint, &fields).unwrap(),
            "Bearer token"
        );
    }
}
