//! Exercise the same ledger through admission, scoped reports, and HTTP.
use super::*;
use cobordum_app::platform_service::UsageFilter;
use cobordum_domain::rbac::{OrgRole, ProjectRole};

async fn new_child(app: &Application, ctx: &AuthContext, root: &AgentRecord) -> AgentRecord {
    app.agent_runtime
        .launch_child_agent(
            ctx,
            root.org_id,
            root.project_id,
            root.id,
            root.current_config_id,
            None,
            "child".into(),
            None,
            None,
            TaintLevel::Trusted,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn budget_changes_are_atomic_unique_and_scoped_to_the_actual_root() {
    let (addr, app) =
        build_app_with_mock(SandboxIsolationMode::Direct, |_| text_resp("charged")).await;
    let (ctx, pat, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    let child = new_child(&app, &ctx, &root).await;
    let other = app
        .auth_org
        .create_project(&ctx, org, "other")
        .await
        .unwrap()
        .id;
    let url = format!("http://{addr}/api/v1/orgs/{org}/budgets");
    let client = reqwest::Client::new();
    let create = |project, agent| {
        client.post(&url).bearer_auth(&pat).json(&json!({
            "scope":{"type":"agent","project_id":project,"agent_id":agent},
            "amount_usd":"1.00","interval":"month"
        }))
    };
    json_response(create(other, root.id), 404).await;
    json_response(create(project, child.id), 400).await;
    let (first, second) = tokio::join!(
        create(project, root.id).send(),
        create(project, root.id).send()
    );
    let mut codes = [
        first.unwrap().status().as_u16(),
        second.unwrap().status().as_u16(),
    ];
    codes.sort();
    assert_eq!(codes, [201, 409]);
    let second = json_response(
        client.post(&url).bearer_auth(&pat).json(&json!({
            "scope":"org","amount_usd":"1.00","interval":"month"
        })),
        201,
    )
    .await;
    assert_eq!(second["budget"]["scope"], "org");
    assert_eq!(second["scope"], json!({"type":"org"}));
    request(&app, &ctx, &child, "child spend").await.unwrap();
    let get = |q: &str| client.get(format!("{url}{q}")).bearer_auth(&pat);
    let list = json_response(get("?limit=1"), 200).await;
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    let first = &list["data"][0];
    assert_eq!(first["scope"]["agent_id"], json!(root.id));
    assert_eq!(first["usage"]["amount_usd"], "0.000025");
    let cursor = list["next_cursor"].as_str().unwrap();
    let next = json_response(get(&format!("?limit=1&cursor={cursor}")), 200).await;
    assert_eq!(next["data"][0]["id"], second["id"]);
    assert_eq!(next["data"][0]["usage"]["amount_usd"], "0.000025");
    assert!(next["next_cursor"].is_null());
    json_response(get(&format!("?scope_type=org&cursor={cursor}")), 400).await;
    json_response(get(&format!("?project_id={project}")), 400).await;
    let scoped = json_response(
        get(&format!(
            "?scope_type=agent&project_id={project}&agent_id={}",
            root.id
        )),
        200,
    )
    .await;
    assert_eq!(scoped["data"], list["data"]);
    let id = first["id"].as_str().unwrap();
    let invalid = client
        .patch(format!("{url}/{id}"))
        .bearer_auth(&pat)
        .json(&json!({"amount_usd":"10", "interval":"day"}))
        .send()
        .await
        .unwrap();
    assert!(
        invalid.status().is_client_error(),
        "budget window is immutable"
    );
    let patch = |amt: &str| {
        client
            .patch(format!("{url}/{id}"))
            .bearer_auth(&pat)
            .json(&json!({"amount_usd":amt}))
    };
    json_response(patch("123456789012345.123456789012345"), 400).await;
    let change = json_response(patch("0.000025"), 200).await;
    assert_eq!(change["amount_usd"], "0.000025");
    assert_eq!(
        request(&app, &ctx, &root, "over budget")
            .await
            .unwrap_err()
            .code,
        ErrorCode::BudgetReached
    );
    let deleted = client
        .delete(format!("{url}/{id}"))
        .bearer_auth(&pat)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 204);
    json_response(patch("1.00"), 404).await;
    json_response(get(&format!("/{id}")), 404).await;
    request(&app, &ctx, &root, "now under budget")
        .await
        .unwrap();
}

#[tokio::test]
async fn usage_visibility_and_subagents_follow_scope_even_with_historical_rows() {
    let (addr, app) = build_app_with_mock(SandboxIsolationMode::Direct, |_| text_resp("ok")).await;
    let (ctx, pat, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    let child = new_child(&app, &ctx, &root).await;
    request(&app, &ctx, &root, "one").await.unwrap();
    request(&app, &ctx, &child, "two").await.unwrap();
    let hidden = app
        .auth_org
        .create_project(&ctx, org, "other")
        .await
        .unwrap()
        .id;
    let mut row = app
        .deps
        .resources
        .list(
            KIND_USAGE_RECORD,
            Some(&org.encode()),
            Some(&project.encode()),
            Some(&root.id.encode()),
            false,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
    // Insert another project's historical record without a live agent or catalog.
    let old_id = PublicId::new(IdKind::Agent);
    row.id = "historical".into();
    row.project_id = Some(hidden.encode());
    row.parent_id = Some(old_id.encode());
    row.payload = json!({"model_name":"historical","input_tokens_total":7,"output_tokens_total":4,"provider_reported_usd":"0.02"});
    app.deps.resources.upsert(row).await.unwrap();
    let mut member = ctx.clone();
    member.org_roles.insert(org, OrgRole::Member);
    member.project_roles.clear();
    member
        .project_roles
        .insert((org, project), ProjectRole::Viewer);
    let visible = app
        .platform
        .usage_report(&member, org, &UsageFilter::default())
        .await
        .unwrap();
    assert_eq!(visible["totals"]["model_calls"], 2);
    assert_eq!(visible["totals"]["tokens"]["input_tokens_total"], 50);
    assert_eq!(visible["totals"]["tokens"]["output_tokens_total"], 30);
    assert_eq!(visible["totals"]["cost"]["effective_usd"], "0.000050");
    assert_eq!(
        visible["totals"]["cost"]["model_calls_with_reported_cost"],
        0
    );
    assert_eq!(visible["by_model"].as_array().unwrap().len(), 1);
    let filter = UsageFilter {
        include_projects: vec![hidden],
        ..Default::default()
    };
    assert_eq!(
        app.platform
            .usage_report(&member, org, &filter)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let client = reqwest::Client::new();
    let get = |path: &str| {
        client
            .get(format!("http://{addr}/api/v1/orgs/{org}/{path}"))
            .bearer_auth(&pat)
    };
    let all = json_response(
        get(&format!(
            "usage?include_project_ids={project}&include_project_ids={hidden}"
        )),
        200,
    )
    .await;
    assert_eq!(all["totals"]["model_calls"], 3);
    assert_eq!(all["totals"]["cost"]["effective_usd"], "0.020050");
    assert_eq!(all["totals"]["cost"]["model_calls_with_reported_cost"], 1);
    let excluded = json_response(get(&format!("usage?exclude_project_ids={hidden}")), 200).await;
    assert_eq!(excluded, visible);
    json_response(
        get(&format!(
            "usage?include_project_ids={project}&exclude_project_ids={hidden}"
        )),
        400,
    )
    .await;
    let profile = root.agent_profile_id.unwrap();
    let page = app
        .platform
        .usage_totals_for_targets(&member, org, &[root.id, child.id, profile, root.id], None)
        .await
        .unwrap();
    assert_eq!(page.len(), 3);
    assert_eq!(page[&root.id], visible["totals"]);
    assert_eq!(page[&child.id]["model_calls"], 1);
    assert_eq!(page[&profile], visible["totals"]);
    let after = app
        .platform
        .usage_totals_for_targets(
            &member,
            org,
            &[profile],
            Some("2100-01-01T00:00:00Z".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(after[&profile]["model_calls"], 0);
    for target in [
        format!("agents/{}", root.id),
        format!("agent-profiles/{profile}"),
    ] {
        json_response(get(&format!("projects/{hidden}/{target}/usage")), 404).await;
        let path = format!("projects/{project}/{target}/usage");
        let direct = json_response(get(&path), 200).await;
        assert_eq!(direct["totals"]["model_calls"], 1);
        let tree = json_response(get(&format!("{path}?include_subagents=true")), 200).await;
        assert_eq!(tree, visible);
    }
    let grouped = json_response(
        get("usage/timeseries?metric=count_model_calls&group_by=model&group_limit=1"),
        200,
    )
    .await;
    assert_eq!(grouped["active_agents"], 2);
    assert_eq!(grouped["series"][0]["name"], "display-model");
    assert_eq!(grouped["series"][0]["total"], 2.0);
    assert_eq!(grouped["series"][1]["kind"], "other");
    assert_eq!(grouped["series"][1]["total"], 1.0);
    let series=json_response(get(&format!("usage/timeseries?agent_profile_ids={profile}&include_subagents=true&group_by=profile&metric=sum_cost")),200).await;
    assert_eq!(series["totals"], visible["totals"]);
    assert_eq!(series["series"][0]["id"], json!(profile));
    assert_eq!(series["series"][0]["total"], 0.00005);
}

#[tokio::test]
async fn hourly_series_include_gaps_and_partition_adjacent_windows() {
    let (addr, app) = build_app_with_mock(SandboxIsolationMode::Direct, |_| text_resp("ok")).await;
    let (ctx, pat, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    request(&app, &ctx, &root, "fixture").await.unwrap();
    let mut row = app
        .deps
        .resources
        .list(KIND_USAGE_RECORD, Some(&org.encode()), None, None, false)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let start = "2024-01-02T00:00:00Z";
    let mid = "2024-01-02T02:00:00Z";
    let end = "2024-01-02T03:00:00Z";
    for (i, t) in [start, mid, end].iter().enumerate() {
        row.id = format!("sample-{i}");
        row.created_at = t.parse().unwrap();
        app.deps.resources.upsert(row.clone()).await.unwrap();
    }
    let client = reqwest::Client::new();
    let get = |q: &str| {
        client
            .get(format!(
                "http://{addr}/api/v1/orgs/{org}/usage/timeseries?{q}"
            ))
            .bearer_auth(&pat)
    };
    let series = json_response(
        get(&format!("since={start}&until={end}&interval=hour")),
        200,
    )
    .await;
    assert_eq!(series["totals"]["model_calls"], 2);
    assert_eq!(series["series"][0]["values"], json!([40.0, 0.0, 40.0]));
    let right = json_response(
        get(&format!(
            "since={end}&until=2024-01-02T04:00:00Z&interval=hour"
        )),
        200,
    )
    .await;
    assert_eq!(right["totals"]["model_calls"], 1);
    let empty = json_response(
        get(&format!(
            "since=2024-01-01T22:00:00Z&until={start}&interval=hour"
        )),
        200,
    )
    .await;
    assert_eq!(empty["series"][0]["values"], json!([0.0, 0.0]));
    for bad in [
        "since=2024-01-01T00:01:00Z",
        "interval=week&interval=day",
        "timezone=missing",
        "group_limit=0",
        "since=2024-01-01T00:00:00Z&until=2024-12-01T00:00:00Z&interval=hour",
    ] {
        json_response(get(bad), 400).await;
    }
}

#[tokio::test]
async fn legacy_target_scopes_resolve_in_the_same_organization_and_child_limits_stay_local() {
    use cobordum_app::platform_service::KIND_BUDGET;

    let (addr, app) =
        build_app_with_mock(SandboxIsolationMode::Direct, |_| text_resp("charged")).await;
    let (ctx, pat, org, project) = setup_user_org_project(&app).await;
    let (root, _) = configured_agent(&app, &ctx, org, project).await;
    let child = new_child(&app, &ctx, &root).await;
    let url = format!("http://{addr}/api/v1/orgs/{org}/budgets");
    let client = reqwest::Client::new();
    let create = |body: Value| client.post(&url).bearer_auth(&pat).json(&body);
    let send = |scope: Value| create(json!({"scope":scope,"amount_usd":"1.00","interval":"month"}));
    json_response(send(json!({"type":"agent","agent_id":root.id})), 400).await;
    let profile = root.agent_profile_id.unwrap();
    let flat = json_response(
        create(json!({
            "scope":"profile","agent_profile_id":profile,"interval":"month","amount_usd":"1.00"
        })),
        201,
    )
    .await;
    assert_eq!(flat["scope"]["project_id"], project.encode());
    json_response(
        send(json!({"type":"profile","project_id":project,"agent_profile_id":profile})),
        409,
    )
    .await;
    let old = app
        .platform
        .create_budget(
            &ctx,
            org,
            BudgetScope::Agent,
            None,
            None,
            Some(root.id),
            BudgetInterval::Lifetime,
            "0.000025",
            false,
        )
        .await
        .unwrap();
    assert_eq!(old.project_id, Some(project));

    // Simulate an existing direct child limit. New requests are root-only.
    let mut existing = app
        .deps
        .resources
        .get(KIND_BUDGET, &old.id.encode())
        .await
        .unwrap()
        .unwrap();
    existing.payload["agent_id"] = json!(child.id);
    app.deps.resources.upsert(existing.clone()).await.unwrap();
    request(&app, &ctx, &root, "independent").await.unwrap();
    request(&app, &ctx, &child, "spend").await.unwrap();
    assert_eq!(
        request(&app, &ctx, &child, "blocked")
            .await
            .unwrap_err()
            .code,
        ErrorCode::BudgetReached
    );
    request(&app, &ctx, &root, "unaffected").await.unwrap();
    let charges = app
        .platform
        .budgets_with_usage(&ctx, org, Some(old.id))
        .await
        .unwrap();
    assert_eq!(charges[0].1.normalize().to_string(), "0.000025");
    app.platform
        .update_budget(&ctx, org, old.id, Some("1.00"), None)
        .await
        .unwrap();
    request(&app, &ctx, &child, "released").await.unwrap();

    // A corrupted budget cannot be skipped by one caller and used by another.
    existing.payload["project_id"] = json!(PublicId::new(IdKind::Project));
    app.deps.resources.upsert(existing).await.unwrap();
    assert!(
        app.platform
            .budgets_with_usage(&ctx, org, Some(old.id))
            .await
            .is_err()
    );
    assert!(request(&app, &ctx, &child, "malformed").await.is_err());
}

#[path = "dispatch.rs"]
mod dispatch;
#[path = "reservations.rs"]
mod reservations;
