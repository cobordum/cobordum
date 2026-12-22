//! Changes to catalog policy, provider credentials and live instructions
//! between request preparation and provider dispatch.
use super::*;
use cobordum_app::agent_runtime_service::KIND_MODEL_PROVIDER;
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use cobordum_ports::mcp::{McpCallResult, McpClientPort, RemoteMcpTool};
use tokio::sync::Notify;

async fn scripted_provider(app: &Application, org: PublicId) -> PublicId {
    let row = app
        .deps
        .resources
        .find_by_name(KIND_MODEL_PROVIDER, Some(&org.encode()), None, "scripted")
        .await
        .unwrap()
        .unwrap();
    PublicId::parse(IdKind::ModelProviderConfig, &row.id).unwrap()
}

#[tokio::test]
async fn registered_local_models_require_exact_provider_and_grant() {
    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, |req| {
        assert_eq!(req.base_url, "http://127.0.0.1:8181");
        text_resp(&req.model_name)
    })
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let source = |name: &str| {
        format!("instruction: test\nmodel: {{provider_config: {name}, name: display-model}}")
    };
    let aliases = ["local-ollama", "LOCAL-OLLAMA", "ollama", "Ollama"];
    for name in aliases {
        app.agent_runtime
            .resolve_model_endpoint(org, name)
            .await
            .unwrap();
        app.agent_runtime
            .create_agent_config(&ctx, org, project, &source(name), ConfigSourceFormat::Yaml)
            .await
            .unwrap();
    }
    let provider = app
        .platform
        .create_model_provider_config(
            &ctx,
            org,
            "local-ollama",
            ModelApiFormat::OllamaNative,
            ModelApiVariant::Default,
            "http://127.0.0.1:8181",
            "none",
            None,
        )
        .await
        .unwrap();
    let model = app
        .platform
        .create_configured_model(
            &ctx,
            org,
            provider.id,
            "display-model",
            "provider-slug",
            true,
            None,
        )
        .await
        .unwrap();
    for name in aliases {
        assert!(
            app.agent_runtime
                .create_agent_config(&ctx, org, project, &source(name), ConfigSourceFormat::Yaml)
                .await
                .is_err(),
            "{name}"
        );
        assert_eq!(
            app.agent_runtime
                .resolve_model_endpoint(org, name)
                .await
                .is_ok(),
            name == provider.name
        );
    }
    let grant = app
        .platform
        .create_grant(&ctx, org, project, KIND_MODEL_GRANT, model.id, json!({}))
        .await
        .unwrap();
    let config = app
        .agent_runtime
        .create_agent_config(
            &ctx,
            org,
            project,
            &source(&provider.name),
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    assert_eq!(config.configured_model_id, Some(model.id));
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, config.id, None, None, None, None, true)
        .await
        .unwrap();
    assert_eq!(
        request(&app, &ctx, &agent, "hello").await.unwrap(),
        "provider-slug"
    );

    app.deps
        .resources
        .hard_delete(KIND_MODEL_GRANT, &grant.id)
        .await
        .unwrap();
    app.platform
        .delete_configured_model(&ctx, org, Some(provider.id), model.id)
        .await
        .unwrap();
    app.platform
        .delete_model_provider(&ctx, org, provider.id)
        .await
        .unwrap();
    for name in aliases {
        assert!(
            app.agent_runtime
                .resolve_model_endpoint(org, name)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn cluster_ownership_survives_reads_and_blocks_tenant_catalog_mutations() {
    let (addr, app) = build_app_with_mock(SandboxIsolationMode::Direct, |_| text_resp("ok")).await;
    let (ctx, pat, org, project) = setup_user_org_project(&app).await;
    let (_, grant) = configured_agent(&app, &ctx, org, project).await;
    let model = app
        .deps
        .resources
        .get(KIND_MODEL_GRANT, &grant)
        .await
        .unwrap()
        .unwrap()
        .parent_id
        .unwrap();
    app.deps
        .resources
        .hard_delete(KIND_MODEL_GRANT, &grant)
        .await
        .unwrap();
    let provider = scripted_provider(&app, org).await;
    let base = format!("http://{addr}/api/v1/orgs/{org}/model-provider-configs/{provider}");
    let client = reqwest::Client::new();
    for (kind, id, url) in [
        (
            KIND_CONFIGURED_MODEL,
            model.clone(),
            format!("{base}/models/{model}"),
        ),
        (KIND_MODEL_PROVIDER, provider.encode(), base),
    ] {
        let mut row = app.deps.resources.get(kind, &id).await.unwrap().unwrap();
        row.payload["management_kind"] = json!("cluster");
        app.deps.resources.upsert(row).await.unwrap();
        let data = json_response(client.get(&url).bearer_auth(&pat), 200).await;
        assert_eq!(data["management_kind"], "cluster");
        json_response(
            client
                .put(&url)
                .bearer_auth(&pat)
                .json(&json!({"name":"replacement"})),
            409,
        )
        .await;
        json_response(client.delete(&url).bearer_auth(&pat), 409).await;
        // Remove the test fixture so the provider's ownership check is
        // exercised with no configured models as an additional blocker.
        if kind == KIND_CONFIGURED_MODEL {
            app.deps.resources.soft_delete(kind, &id).await.unwrap();
        }
    }
}

#[tokio::test]
async fn retries_recheck_live_instructions_and_reload_rotated_credentials() {
    for rotate in [false, true] {
        let requested = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let (signal, gate) = (requested.clone(), resume.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let app = build_app_with_async_mock_configured(
            SandboxIsolationMode::Direct,
            move |req| {
                let (signal, gate) = (signal.clone(), gate.clone());
                let n = count.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        assert_eq!(
                            req.auth_header_value.as_deref(),
                            Some("Bearer first-test-value")
                        );
                        signal.notify_one();
                        gate.notified().await;
                        return Err(DomainError::rate_limited("throttled", 0));
                    }
                    if rotate {
                        assert_eq!(
                            req.auth_header_value.as_deref(),
                            Some("Bearer second-test-value")
                        );
                    } else {
                        assert_eq!(req.system_instruction, "new instruction");
                        assert!(req.options.conversation_key.is_none());
                    }
                    Ok(text_resp("fresh"))
                }
            },
            |deps| deps.config.queue_only_async = true,
        )
        .await;
        let (ctx, _, org, project) = setup_user_org_project(&app).await;
        let (agent, _) = configured_agent(&app, &ctx, org, project).await;
        let secret = app
            .secret_skill_memory
            .create_secret(
                &ctx,
                org,
                "primary",
                SecretKind::Generic,
                SecretOwnerKind::Org,
                None,
                BTreeMap::from([("value".to_owned(), "first-test-value".to_owned())]),
                json!({}),
            )
            .await
            .unwrap();
        app.platform
            .save_provider(
                &ctx,
                org,
                Some(scripted_provider(&app, org).await),
                &json!({"auth_kind":"bearer_token","credential_secret_id":secret.id}),
            )
            .await
            .unwrap();
        let second = Application::new(app.deps.clone());
        let edit = async {
            tokio::time::timeout(std::time::Duration::from_secs(5), requested.notified())
                .await
                .unwrap();
            if rotate {
                second
                    .secret_skill_memory
                    .add_secret_version(
                        &ctx,
                        org,
                        secret.id,
                        BTreeMap::from([("value".to_owned(), "second-test-value".to_owned())]),
                    )
                    .await
                    .unwrap();
            } else {
                second.agent_runtime.update_agent_config_live(&ctx,org,project,agent.id,
                    "instruction: new instruction\nmodel: {provider_config: scripted, name: display-model, cache_retention: none}",
                    ConfigSourceFormat::Yaml,Some(agent.current_config_id)).await.unwrap();
            }
            resume.notify_one();
        };
        let (out, _) = tokio::join!(request(&app, &ctx, &agent, "hello"), edit);
        if rotate {
            assert_eq!(out.unwrap(), "fresh");
        } else {
            assert_eq!(out.unwrap_err().code, ErrorCode::Conflict);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                request(&app, &ctx, &agent, "follow-up").await.unwrap(),
                "fresh"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}

struct PendingDiscovery {
    requested: Notify,
    resume: Notify,
}

#[async_trait]
impl McpClientPort for PendingDiscovery {
    async fn discover_tools(&self, _: &str, _: Option<&str>) -> DomainResult<Vec<RemoteMcpTool>> {
        self.requested.notify_one();
        self.resume.notified().await;
        Ok(Vec::new())
    }

    async fn call_tool(
        &self,
        _: &str,
        _: Option<&str>,
        _: &str,
        _: Value,
    ) -> DomainResult<McpCallResult> {
        panic!("no tools should be invoked")
    }
}

#[tokio::test]
async fn grant_revoked_during_mcp_discovery_prevents_the_first_model_dispatch() {
    let discovery = Arc::new(PendingDiscovery {
        requested: Notify::new(),
        resume: Notify::new(),
    });
    let app = build_app_with_async_mock_configured(
        SandboxIsolationMode::Direct,
        |_| async { panic!("revoked model must not be invoked") },
        |deps| {
            deps.config.queue_only_async = true;
            deps.mcp_client = discovery.clone();
        },
    )
    .await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let (agent, grant) = configured_agent(&app, &ctx, org, project).await;
    app.agent_runtime.update_agent_config_live(&ctx,org,project,agent.id,
        "instruction: test\nmodel: {provider_config: scripted, name: display-model}\nmcp:\n  demo: {url: http://127.0.0.1:8080}",
        ConfigSourceFormat::Yaml,Some(agent.current_config_id)).await.unwrap();
    let second = Application::new(app.deps.clone());
    let revoke = async {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            discovery.requested.notified(),
        )
        .await
        .unwrap();
        second
            .platform
            .update_model_grant(&ctx, org, project, &grant, &json!({"enabled":false}))
            .await
            .unwrap();
        discovery.resume.notify_one();
    };
    let (out, _) = tokio::join!(request(&app, &ctx, &agent, "hello"), revoke);
    assert_eq!(out.unwrap_err().code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn catalog_deletions_serialize_with_creating_models_and_granting_access() {
    fn one_winner<T>(create: DomainResult<T>, delete: DomainResult<()>) -> bool {
        match (create, delete) {
            (Ok(_), Err(e)) => {
                assert_eq!(e.code, ErrorCode::Conflict);
                true
            }
            (Err(e), Ok(())) => {
                assert!(matches!(e.code, ErrorCode::Conflict | ErrorCode::NotFound));
                false
            }
            _ => panic!("exactly one catalog mutation must commit"),
        }
    }

    let (_, app) = build_app_with_mock(SandboxIsolationMode::Direct, |_| text_resp("ok")).await;
    let (ctx, _, org, project) = setup_user_org_project(&app).await;
    let other = Application::new(app.deps.clone());
    let owner = app
        .platform
        .create_model_provider_config(
            &ctx,
            org,
            "stable",
            ModelApiFormat::OpenaiChatCompletions,
            ModelApiVariant::Default,
            "http://127.0.0.1:8181",
            "none",
            None,
        )
        .await
        .unwrap();
    for round in 0..4 {
        let name = format!("race-{round}");
        let provider = app
            .platform
            .create_model_provider_config(
                &ctx,
                org,
                &name,
                ModelApiFormat::OpenaiChatCompletions,
                ModelApiVariant::Default,
                "http://127.0.0.1:8181",
                "none",
                None,
            )
            .await
            .unwrap();
        let create = app.platform.create_configured_model(
            &ctx,
            org,
            provider.id,
            "demo",
            "demo",
            true,
            None,
        );
        let delete = other.platform.delete_model_provider(&ctx, org, provider.id);
        let (created, deleted) = tokio::join!(create, delete);
        let exists = one_winner(created, deleted);
        assert_eq!(
            app.deps
                .resources
                .get(KIND_MODEL_PROVIDER, &provider.id.encode())
                .await
                .unwrap()
                .is_some(),
            exists
        );

        let model = app
            .platform
            .create_configured_model(&ctx, org, owner.id, &name, &name, true, None)
            .await
            .unwrap();
        let enable_existing = round % 2 == 1;
        let disabled = if enable_existing {
            Some(
                app.platform
                    .create_grant(
                        &ctx,
                        org,
                        project,
                        KIND_MODEL_GRANT,
                        model.id,
                        json!({"enabled":false}),
                    )
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        let grant = async {
            if let Some(disabled) = disabled {
                app.platform
                    .update_model_grant(&ctx, org, project, &disabled.id, &json!({"enabled":true}))
                    .await
            } else {
                app.platform
                    .create_grant(&ctx, org, project, KIND_MODEL_GRANT, model.id, json!({}))
                    .await
            }
        };
        let delete = other
            .platform
            .delete_configured_model(&ctx, org, Some(owner.id), model.id);
        let (granted, deleted) = tokio::join!(grant, delete);
        let exists = one_winner(granted, deleted);
        assert_eq!(
            app.deps
                .resources
                .get(KIND_CONFIGURED_MODEL, &model.id.encode())
                .await
                .unwrap()
                .is_some(),
            exists
        );
        let rows = app
            .deps
            .resources
            .list(
                KIND_MODEL_GRANT,
                Some(&org.encode()),
                Some(&project.encode()),
                Some(&model.id.encode()),
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            rows.iter()
                .filter(|r| r.state.as_deref() == Some("active"))
                .count(),
            usize::from(exists)
        );
    }
}
