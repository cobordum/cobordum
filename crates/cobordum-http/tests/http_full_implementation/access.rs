//! Access-control contracts exercised through the application and its HTTP boundary.
use super::*;
use cobordum_app::auth_org_service::*;
use cobordum_domain::bearer_token::hash_token_sha256;
use cobordum_domain::error::ErrorCode;
use cobordum_domain::rbac::{Action, AuthContext, OrgRole, ProjectRole};
use serde_json::{Value, json};

const PASS: &str = "Str0ng!Passw0rd#2026";

async fn user(app: &Application, email: &str) -> (AuthContext, AuthSessionTokens) {
    let tokens = app
        .auth_org
        .create_user_with_password(email, PASS, "Test")
        .await
        .unwrap();
    let ctx = app
        .auth_org
        .authenticate_session(&tokens.session_token, None, false)
        .await
        .unwrap();
    (ctx, tokens)
}

async fn context(app: &Application, principal: PublicId) -> AuthContext {
    app.auth_org
        .build_auth_context(PrincipalKind::User, principal, true)
        .await
        .unwrap()
}

async fn owner(app: &Application) -> (AuthContext, PublicId, PublicId) {
    let (creator, _) = user(app, &format!("{}@example.org", Uuid::new_v4())).await;
    let (org, project) = app.auth_org.create_org(&creator, "Scoped").await.unwrap();
    (context(app, creator.principal_id).await, org.id, project.id)
}

async fn add(
    app: &Application,
    creator: &AuthContext,
    org: PublicId,
    target: &AuthContext,
    role: OrgRole,
) {
    let email = app.auth_org.get_me(target).await.unwrap().email;
    let inv = app
        .auth_org
        .create_invitation(creator, org, &email, role)
        .await
        .unwrap();
    app.auth_org
        .respond_invitation(target, inv.id, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn stale_owner_cannot_deactivate_or_authorize_after_a_role_change() {
    let (_, app) = spawn_server(true).await;
    let (a, org, _) = owner(&app).await;
    let (stale, _) = user(&app, "second@example.org").await;
    add(&app, &a, org, &stale, OrgRole::Owner).await;
    app.auth_org
        .update_member_role(&a, org, a.principal_id, OrgRole::Member)
        .await
        .unwrap();
    // Fresh owner role is absent from the recipient's pre-admission context.
    assert_eq!(
        app.auth_org.deactivate_me(&stale).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    // Conversely the creator's old context still carries the owner role.
    assert_eq!(
        app.auth_org
            .create_invitation(&a, org, "late@example.org", OrgRole::Owner)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        app.auth_org.delete_org(&a, org).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
}

#[tokio::test]
async fn inactive_owners_are_never_counted() {
    let (_, app) = spawn_server(true).await;
    let (a, org, _) = owner(&app).await;
    let (b, _) = user(&app, "leaving@example.org").await;
    add(&app, &a, org, &b, OrgRole::Owner).await;
    app.auth_org
        .deactivate_me(&context(&app, b.principal_id).await)
        .await
        .unwrap();
    assert_eq!(
        app.auth_org
            .remove_org_member(&a, org, a.principal_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        app.auth_org.list_org_members(&a, org).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn existing_membership_cannot_be_replaced_by_an_invite() {
    let (_, app) = spawn_server(true).await;
    let (a, org, _) = owner(&app).await;
    let email = app.auth_org.get_me(&a).await.unwrap().email;
    assert_eq!(
        app.auth_org
            .create_invitation(&a, org, &email, OrgRole::Member)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    // A legacy pending invitation created before the membership existed.
    let inv = app
        .auth_org
        .create_invitation(&a, org, "other@example.org", OrgRole::Member)
        .await
        .unwrap();
    let mut row = app
        .deps
        .resources
        .get(KIND_INVITATION, &inv.id.encode())
        .await
        .unwrap()
        .unwrap();
    row.name = Some(email.clone());
    row.payload["email"] = json!(email);
    app.deps.resources.upsert(row).await.unwrap();
    assert_eq!(
        app.auth_org
            .respond_invitation(&a, inv.id, true)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        context(&app, a.principal_id).await.effective_org_role(org),
        Some(OrgRole::Owner)
    );
    app.auth_org
        .respond_invitation(&a, inv.id, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn project_grants_require_a_live_scoped_principal_and_do_not_survive_rejoining() {
    let (_, app) = spawn_server(true).await;
    let (a, org, project) = owner(&app).await;
    let (b, _) = user(&app, "join@example.org").await;
    let (other, other_org, other_project) = owner(&app).await;
    let (foreign, _) = app
        .auth_org
        .create_org_api_key(&other, other_org, "foreign", OrgRole::Member)
        .await
        .unwrap();
    for invalid in [b.principal_id, foreign.id, PublicId::new(IdKind::Machine)] {
        assert_eq!(
            app.auth_org
                .set_project_role(&a, org, project, invalid, ProjectRole::Admin)
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }
    assert_eq!(
        app.auth_org
            .upsert_actor(
                &a,
                org,
                other_project,
                "external",
                None,
                "foreign",
                Value::Null
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    add(&app, &a, org, &b, OrgRole::Member).await;
    add(&app, &other, other_org, &b, OrgRole::Member).await;
    for (actor, oid, pid) in [(&a, org, project), (&other, other_org, other_project)] {
        app.auth_org
            .set_project_role(actor, oid, pid, b.principal_id, ProjectRole::Admin)
            .await
            .unwrap();
    }
    app.auth_org
        .remove_org_member(&a, org, b.principal_id)
        .await
        .unwrap();
    add(&app, &a, org, &b, OrgRole::Member).await;
    let rejoined = context(&app, b.principal_id).await;
    assert!(!rejoined.can_project(org, project, Action::ProjectRead));
    assert!(rejoined.can_project(other_org, other_project, Action::ProjectAccessManage));
    app.auth_org
        .set_project_role(&a, org, project, b.principal_id, ProjectRole::Viewer)
        .await
        .unwrap();
    assert!(
        context(&app, b.principal_id)
            .await
            .can_project(org, project, Action::ProjectRead)
    );
}

#[tokio::test]
async fn transaction_races_preserve_a_live_owner_and_consume_invites_once() {
    let (_, app) = spawn_server(true).await;
    race_contracts(&app, &app).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_ACCESS_DATABASE_URL"]
async fn access_transactions_across_independent_pools() {
    let url = std::env::var("COBORDUM_TEST_ACCESS_DATABASE_URL").unwrap();
    let (_, a) = spawn_server_with_store(
        true,
        Arc::new(UnifiedSqlStore::connect(&url).await.unwrap()),
    )
    .await;
    let (_, b) = spawn_server_with_store(
        true,
        Arc::new(UnifiedSqlStore::connect(&url).await.unwrap()),
    )
    .await;
    race_contracts(&a, &b).await;
}

async fn race_contracts(app: &Application, peer: &Application) {
    use cobordum_app::platform_service::BudgetAttachment;
    use cobordum_domain::budget::{BudgetInterval, BudgetScope};
    let email = format!("{}@example.org", Uuid::new_v4());
    let variant = format!(" {} ", email.to_uppercase());
    let (one, two) = tokio::join!(
        app.auth_org.create_user_with_password(&email, PASS, "One"),
        peer.auth_org
            .create_user_with_password(&variant, PASS, "Two"),
    );
    let (user_record, err) = match (one, two) {
        (Ok(v), Err(e)) | (Err(e), Ok(v)) => (v, e),
        _ => panic!("duplicate email was not serialized"),
    };
    assert_eq!(err.code, ErrorCode::Conflict);
    let account = context(app, user_record.user.id).await;
    let monthly = BudgetAttachment {
        interval: BudgetInterval::Month,
        amount_usd: "12.34".into(),
        reserve_estimated_cost: true,
    };
    let invalid = vec![monthly.clone(), monthly.clone()];
    let valid = [monthly];
    let duplicate = app
        .auth_org
        .create_org_with_budgets(&account, "Rollback", Some("key"), &invalid)
        .await
        .unwrap_err();
    assert_eq!(duplicate.code, ErrorCode::Conflict);
    // A failed attachment must roll back not only the budget and its
    // owner, but also the receipt. The same key can still win once.
    let (one, two) = tokio::join!(
        app.auth_org
            .create_org_with_budgets(&account, "First", Some("key"), &valid),
        peer.auth_org
            .create_org_with_budgets(&account, "Second", Some("key"), &valid),
    );
    let ((x, created_one), (y, created_two)) = (one.unwrap(), two.unwrap());
    assert_ne!(created_one, created_two);
    assert_eq!(x.org.id, y.org.id);
    assert_eq!(x.project, y.project);
    let account = context(peer, account.principal_id).await;
    let org = x.org.id;
    assert_eq!(account.org_roles.len(), 1);
    let duplicate = app
        .auth_org
        .create_project_with_budgets(&account, org, "Rollback", Some("key"), &invalid)
        .await
        .unwrap_err();
    assert_eq!(duplicate.code, ErrorCode::Conflict);
    let (one, two) = tokio::join!(
        app.auth_org
            .create_project_with_budgets(&account, org, "Third", Some("key"), &valid),
        peer.auth_org
            .create_project_with_budgets(&account, org, "Fourth", Some("key"), &valid),
    );
    let ((x, created_one), (y, created_two)) = (one.unwrap(), two.unwrap());
    assert_ne!(created_one, created_two);
    assert_eq!(x, y);
    let budgets = peer
        .platform
        .budgets_with_usage(&account, org, None)
        .await
        .unwrap();
    assert_eq!(budgets.len(), 2);
    assert!(budgets.iter().any(|(b, _)| b.scope == BudgetScope::Org));
    let budget = budgets
        .iter()
        .find(|(b, _)| b.project_id == Some(x.id))
        .unwrap()
        .0
        .id;
    app.platform
        .delete_budget(&account, org, budget)
        .await
        .unwrap();
    let (replay, created) = peer
        .auth_org
        .create_project_with_budgets(&account, org, "Retry", Some("key"), &valid)
        .await
        .unwrap();
    assert!(!created);
    assert_eq!(replay, x);
    assert_eq!(
        app.platform
            .budgets_with_usage(&account, org, None)
            .await
            .unwrap()
            .len(),
        1
    );
    let (b, _) = user(app, &format!("{}@tests.io", Uuid::new_v4())).await;
    add(app, &account, org, &b, OrgRole::Owner).await;
    let b = context(app, b.principal_id).await;
    let (deactivated, demoted) = tokio::join!(
        app.auth_org.deactivate_me(&b),
        peer.auth_org
            .update_member_role(&account, org, account.principal_id, OrgRole::Member),
    );
    assert_ne!(deactivated.is_ok(), demoted.is_ok());
    let remaining = app.auth_org.list_org_members(&account, org).await.unwrap();
    assert_eq!(
        remaining
            .iter()
            .filter(|m| m.role == OrgRole::Owner)
            .count(),
        1
    );
    let (a, org, project) = owner(app).await;
    let (b, _) = user(peer, &format!("{}@tests.io", Uuid::new_v4())).await;
    add(app, &a, org, &b, OrgRole::Member).await;
    let (granted, removed) = tokio::join!(
        app.auth_org
            .set_project_role(&a, org, project, b.principal_id, ProjectRole::Admin),
        peer.auth_org.remove_org_member(&a, org, b.principal_id),
    );
    removed.unwrap();
    if let Err(e) = granted {
        assert_eq!(e.code, ErrorCode::NotFound);
    }
    add(peer, &a, org, &b, OrgRole::Member).await;
    assert!(
        !context(app, b.principal_id)
            .await
            .can_project(org, project, Action::ProjectRead)
    );
    let (a, org, _) = owner(app).await;
    let email = format!("{}@example.org", Uuid::new_v4());
    let (b, _) = user(peer, &email).await;
    let (first, second) = tokio::join!(
        app.auth_org
            .create_invitation(&a, org, &email, OrgRole::Owner),
        peer.auth_org
            .create_invitation(&a, org, &email, OrgRole::Owner),
    );
    let (inv, err) = match (first, second) {
        (Ok(inv), Err(e)) | (Err(e), Ok(inv)) => (inv, e),
        _ => panic!("duplicate pending invitation was not serialized"),
    };
    assert_eq!(err.code, ErrorCode::Conflict);
    let (accepted, declined) = tokio::join!(
        app.auth_org.respond_invitation(&b, inv.id, true),
        peer.auth_org.respond_invitation(&b, inv.id, false),
    );
    assert_ne!(accepted.is_ok(), declined.is_ok());
    let admitted = context(peer, b.principal_id).await;
    assert_eq!(admitted.can_org(org, Action::OrgOwn), accepted.is_ok());
    if declined.is_ok() {
        add(app, &a, org, &b, OrgRole::Owner).await;
    }
    let b = context(peer, b.principal_id).await;
    let (demoted, removed) = tokio::join!(
        app.auth_org
            .update_member_role(&a, org, a.principal_id, OrgRole::Member),
        peer.auth_org.remove_org_member(&b, org, b.principal_id),
    );
    assert_ne!(demoted.is_ok(), removed.is_ok());
    let survivor = if demoted.is_ok() { &b } else { &a };
    assert_eq!(
        app.auth_org
            .list_org_members(survivor, org)
            .await
            .unwrap()
            .iter()
            .filter(|m| m.role == OrgRole::Owner)
            .count(),
        1
    );
}

#[tokio::test]
async fn expired_or_malformed_sessions_and_missing_csrf_fail_closed() {
    let (_, app) = spawn_server(true).await;
    let (_, tokens) = user(&app, "session@example.org").await;
    let hash = hash_token_sha256(&tokens.session_token);
    let mut row = app
        .deps
        .resources
        .get(KIND_SESSION, &hash)
        .await
        .unwrap()
        .unwrap();
    row.payload["csrf_token_hash"] = Value::Null;
    app.deps.resources.upsert(row.clone()).await.unwrap();
    assert_eq!(
        app.auth_org
            .authenticate_session(&tokens.session_token, None, true)
            .await
            .unwrap_err()
            .code,
        ErrorCode::CsrfCheckFailed
    );
    for expiry in [json!("invalid"), Value::Null, json!("2000-01-01T00:00:00Z")] {
        row.payload["expires_at"] = expiry;
        app.deps.resources.upsert(row.clone()).await.unwrap();
        assert_eq!(
            app.auth_org
                .authenticate_session(&tokens.session_token, None, false)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
    }
}

async fn json_at(request: reqwest::RequestBuilder, expected: u16) -> Value {
    let resp = request.send().await.unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status.as_u16(), expected, "response: {body}");
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
async fn identity_pagination_filters_before_selecting_a_cursor_and_keeps_cli_envelopes() {
    let (addr, app) = spawn_server(true).await;
    let (a, org, project) = owner(&app).await;
    let (_, pat) = app.auth_org.create_pat(&a, "tests").await.unwrap();
    let client = reqwest::Client::new();
    let base = format!("http://{addr}/api/v1");
    let org_url = format!("{base}/orgs/{org}");
    let get = |url: String| client.get(url).bearer_auth(&pat);
    for email in ["member1@tests.io", "member2@tests.io"] {
        let (b, _) = user(&app, email).await;
        add(&app, &a, org, &b, OrgRole::Member).await;
    }
    let members = format!("{org_url}/members");
    let updated = json_at(
        client
            .patch(format!("{members}/me"))
            .bearer_auth(&pat)
            .json(&json!({"display_name":"Álice", "welcome_pending": false})),
        200,
    )
    .await;
    assert_eq!(updated["member"]["display_name"], "Álice");
    assert_eq!(updated["welcome_pending"], false);
    json_at(
        client
            .patch(format!("{members}/me"))
            .bearer_auth(&pat)
            .json(&json!({"display_name":"Changed", "welcome_pending": null})),
        422,
    )
    .await;
    assert_eq!(json_at(get(format!("{members}/me")), 200).await, updated);
    let list = format!("{members}?name=t*&sort=name&limit=1");
    let first = json_at(get(list.clone()), 200).await;
    assert_eq!(first["data"][0]["display_name"], "Test");
    assert_eq!(first["members"][0]["user_id"], first["data"][0]["user_id"]);
    let cursor = first["next_cursor"].as_str().unwrap();
    let last = json_at(get(format!("{list}&cursor={cursor}")), 200).await;
    assert_ne!(last["data"][0]["user_id"], first["data"][0]["user_id"]);
    assert!(last["next_cursor"].is_null());
    for query in [
        "limit=0",
        "sort=unknown",
        &format!("sort=-name&name=t*&cursor={cursor}"),
    ] {
        json_at(get(format!("{members}?{query}")), 400).await;
    }
    let orgs = json_at(get(format!("{base}/orgs")), 200).await;
    assert_eq!(orgs["data"][0]["role"], "owner");
    assert_eq!(orgs["organizations"][0]["id"], org.encode());
    let projects = json_at(get(format!("{org_url}/projects")), 200).await;
    assert_eq!(projects["data"][0]["id"], project.encode());
    assert_eq!(projects["projects"][0]["project"]["id"], project.encode());
    let detail = json_at(get(format!("{org_url}/projects/{project}")), 200).await;
    assert_eq!(detail["project"], projects["projects"][0]["project"]);
    assert_eq!(detail["access"], projects["data"][0]["access"]);
    assert_eq!(detail["access"]["can_manage_access"], true);
    let tokens = json_at(get(format!("{base}/personal-access-tokens")), 200).await;
    assert_eq!(tokens["data"][0]["token_id"], tokens["tokens"][0]["id"]);
}

#[tokio::test]
async fn external_actor_identity_is_namespaced_and_partial_updates_preserve_omitted_fields() {
    let (addr, app) = spawn_server(true).await;
    let (a, org, project) = owner(&app).await;
    let (_, pat) = app.auth_org.create_pat(&a, "test").await.unwrap();
    let actors = format!("http://{addr}/api/v1/orgs/{org}/projects/{project}/actors");
    let client = reqwest::Client::new();
    let put = |body: Value| client.put(&actors).bearer_auth(&pat).json(&body);
    let params = |tenant: &str| json!({"provider_user_id":"shared", "provider_tenant_id":tenant, "display_name":"First"});
    let first = json_at(put(params("a")), 200).await;
    assert_eq!(json_at(put(params("a")), 200).await, first);
    let second = json_at(put(params("b")), 200).await;
    assert_ne!(first["id"], second["id"]);
    let update = json_at(
        put(json!({"external_id":"shared", "provider_tenant_id":"a", "metadata":{"x":"ok"}})),
        200,
    )
    .await;
    assert_eq!(update["id"], first["id"]);
    assert_eq!(update["actor"]["display_name"], "First");
    let retry = json!({
        "provider_user_id": "shared", "provider_tenant_id": "a",
        "display_name": "First", "metadata": {"x": "ok"}
    });
    assert_eq!(json_at(put(retry), 200).await, update);
    let result = json_at(
        client
            .get(format!(
                "{actors}?provider=external&provider_tenant_id=a&limit=1"
            ))
            .bearer_auth(&pat),
        200,
    )
    .await;
    assert_eq!(result["actors"].as_array().unwrap().len(), 1);
    assert_eq!(result["data"][0], update["actor"]);
    assert!(result["next_cursor"].is_null());
    json_at(
        put(json!({"provider":"cobordum","provider_user_id":"not-external"})),
        400,
    )
    .await;
    // PostgreSQL cannot store these values, so no database accepts them.
    for field in ["provider_user_id", "provider_tenant_id", "display_name"] {
        let mut body = params("a");
        body[field] = "a\0b".into();
        json_at(put(body), 400).await;
    }
    let get = |path: String| client.get(path).bearer_auth(&pat);
    let id = first["id"].as_str().unwrap();
    assert_eq!(json_at(get(format!("{actors}/{id}")), 200).await["id"], id);
    json_at(get(format!("{actors}/%00")), 400).await;
    let missing = PublicId::new(IdKind::Actor);
    json_at(get(format!("{actors}/{missing}")), 404).await;
    let agents = actors.replace("/actors", "/agents");
    json_at(get(format!("{agents}/%00/inputs/backlog")), 400).await;
}

#[tokio::test]
async fn stored_names_reject_only_values_an_index_cannot_hold() {
    let (addr, app) = spawn_server(true).await;
    let (a, org, project) = owner(&app).await;
    let (_, pat) = app.auth_org.create_pat(&a, "test").await.unwrap();
    let base = format!("http://{addr}/api/v1/orgs/{org}/projects/{project}");
    let client = reqwest::Client::new();
    let post = |path: &str, body: Value| {
        client
            .post(format!("{base}/{path}"))
            .bearer_auth(&pat)
            .json(&body)
    };
    let cfg = app
        .agent_runtime
        .create_agent_config(
            &a,
            org,
            project,
            "instruction: test\nmodel: {provider_config: local-ollama, name: mock-model}",
            cobordum_domain::agent_config::ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    // Longer than a display name and with inner whitespace, as before.
    let accepted = format!("nightly  {}", "x".repeat(300));
    let mut exporter = None;
    for (name, status) in [
        (accepted, 201),
        ("x".repeat(2049), 400),
        ("a\0b".to_owned(), 400),
    ] {
        let suite = json!({"name":name,"target_agent_config_id":cfg.id,"pass_threshold_pct":100,
            "cases":[{"case_id":"a","name":"a","input_message":"a",
                "assertions":[{"kind":"contains","substring":"a","case_insensitive":false}]}]});
        json_at(post("eval-suites", suite), status).await;
        let destination = json!({"name":name,"endpoint":"http://127.0.0.1:9"});
        let created = json_at(post("otel-exporters", destination), status).await;
        let id = exporter.get_or_insert_with(|| created["id"].as_str().unwrap().to_owned());
        json_at(
            client
                .patch(format!("{base}/otel-exporters/{id}"))
                .bearer_auth(&pat)
                .json(&json!({"name":name})),
            if status == 201 { 200 } else { status },
        )
        .await;
        let code = app
            .auth_org
            .create_oauth_code(
                &a,
                &name,
                "http://127.0.0.1:1/cb",
                &"c".repeat(43),
                "S256",
                "openid",
            )
            .await;
        assert_eq!(code.is_ok(), status == 201, "{code:?}");
    }
}

#[tokio::test]
async fn invitation_authority_and_key_revocation_follow_current_roles() {
    let (addr, app) = spawn_server(true).await;
    let (a, org, project) = owner(&app).await;
    let (_, pat) = app.auth_org.create_pat(&a, "test").await.unwrap();
    let client = reqwest::Client::new();
    let base = format!("http://{addr}/api/v1");
    let keys = format!("{base}/orgs/{org}/api-keys");
    let created = json_at(
        client
            .post(&keys)
            .bearer_auth(&pat)
            .json(&json!({"name":"cli","org_role":"admin"})),
        201,
    )
    .await;
    let id = created["api_key"]["token_id"].as_str().unwrap();
    let key_id = PublicId::parse(IdKind::OrgApiKey, id).unwrap();
    let token = created["token"].as_str().unwrap();
    let key = app
        .auth_org
        .authenticate_bearer(token, "/api/v1/orgs")
        .await
        .unwrap();
    assert_eq!(
        app.auth_org
            .create_org_api_key(&key, org, "nested", OrgRole::Member)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert!(key.can_org(org, Action::OrgManage));
    let email = "invitee@tests.io";
    let (recipient, _) = user(&app, email).await;
    let (_, recipient_pat) = app.auth_org.create_pat(&recipient, "user").await.unwrap();
    let invitation = app
        .auth_org
        .create_invitation(&key, org, email, OrgRole::Member)
        .await
        .unwrap();
    let mine = || {
        client
            .get(format!("{base}/invitations?limit=1"))
            .bearer_auth(&recipient_pat)
    };
    let list = json_at(mine(), 200).await;
    assert_eq!(list["data"][0]["id"], invitation.id.encode());
    assert_eq!(list["invitations"][0]["org_role"], "member");
    for body in [
        json!({"org_role":"member", "name": null}),
        json!({"org_role": null, "name":"Changed"}),
    ] {
        json_at(
            client
                .patch(format!("{keys}/{id}"))
                .bearer_auth(&pat)
                .json(&body),
            422,
        )
        .await;
    }
    assert_eq!(json_at(mine(), 200).await, list);
    let updated = json_at(
        client
            .patch(format!("{keys}/{id}"))
            .bearer_auth(&pat)
            .json(&json!({"org_role":"member"})),
        200,
    )
    .await;
    assert_eq!(updated["api_key"]["role"], "member");
    assert_eq!(updated["org_role"], "member");
    assert_eq!(json_at(mine(), 200).await["data"], json!([]));
    assert!(
        app.auth_org
            .respond_invitation(&recipient, invitation.id, true)
            .await
            .is_err()
    );
    assert!(
        app.auth_org
            .create_invitation(&key, org, email, OrgRole::Member)
            .await
            .is_err()
    );
    app.auth_org
        .set_project_role(&a, org, project, key_id, ProjectRole::Developer)
        .await
        .unwrap();
    let grants = json_at(
        client
            .get(format!("{keys}/{id}/projects"))
            .bearer_auth(&pat),
        200,
    )
    .await;
    assert_eq!(grants["data"][0]["project_id"], project.encode());
    assert_eq!(grants["projects"][0]["role"], "developer");
    let revoke = || client.post(format!("{keys}/{id}/revoke")).bearer_auth(&pat);
    let revoked = json_at(revoke(), 200).await;
    assert_eq!(revoked["org_role"], "");
    assert!(revoked["revoked_at"].is_string());
    assert_eq!(json_at(revoke(), 200).await, revoked);
    let list = json_at(client.get(&keys).bearer_auth(&pat), 200).await;
    assert_eq!(list["data"][0]["org_role"], "");
    assert!(list["api_keys"][0]["revoked_at"].is_string());
    assert!(
        app.auth_org
            .authenticate_bearer(token, "/api/v1/orgs")
            .await
            .is_err()
    );
    assert!(
        app.deps
            .resources
            .list(
                KIND_PROJECT_MEMBER,
                Some(&org.encode()),
                None,
                Some(id),
                false
            )
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn browser_mutations_require_the_selected_sessions_csrf_and_pat_creation_needs_a_session() {
    let (addr, app) = spawn_server(true).await;
    let (a, first) = user(&app, "first@tests.io").await;
    let (_, second) = user(&app, "second@tests.io").await;
    let client = reqwest::Client::new();
    let logout = format!("http://{addr}/api/auth/logout");
    let pats = format!("http://{addr}/api/v1/personal-access-tokens");
    let cookies = format!(
        "cobordum_session={}; __Host-cobordum_session={}",
        second.session_token, first.session_token
    );
    let post = |url: &str| client.post(url).header("cookie", &cookies);
    json_at(post(&logout), 403).await;
    json_at(
        post(&logout).header("X-Cobordum-CSRF", &second.csrf_token),
        403,
    )
    .await;
    let created = json_at(
        post(&pats)
            .header("X-Cobordum-CSRF", &first.csrf_token)
            .json(&json!({"name":"primary"})),
        201,
    )
    .await;
    assert_eq!(created["token_record"]["user_id"], a.principal_id.encode());
    assert_eq!(created["token_record"], created["personal_access_token"]);
    let token = created["token"].as_str().unwrap();
    json_at(
        client
            .post(&pats)
            .bearer_auth(token)
            .json(&json!({"name":"second"})),
        403,
    )
    .await;
    let id = created["token_record"]["id"].as_str().unwrap();
    let revoked = json_at(
        client
            .post(format!("{pats}/{id}/revoke"))
            .bearer_auth(token),
        200,
    )
    .await;
    assert_eq!(revoked["id"], id);
    assert!(revoked["revoked_at"].is_string());
    assert!(
        app.auth_org
            .authenticate_bearer(token, "/api/v1/me")
            .await
            .is_err()
    );
    json_at(
        post(&logout).header("X-Cobordum-CSRF", &first.csrf_token),
        200,
    )
    .await;
    assert!(
        app.auth_org
            .authenticate_session(&first.session_token, None, false)
            .await
            .is_err()
    );
    assert!(
        app.auth_org
            .authenticate_session(&second.session_token, None, false)
            .await
            .is_ok()
    );
}

async fn approved_device(app: &Application, ctx: &AuthContext, scope: &str) -> String {
    let pending = app.auth_org.create_device_flow("cli", scope).await.unwrap();
    let code = pending["user_code"].as_str().unwrap();
    app.auth_org
        .authorize_device_flow(ctx, code, true)
        .await
        .unwrap();
    assert_eq!(
        app.auth_org
            .authorize_device_flow(ctx, code, false)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    pending["device_code"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn oauth_consent_and_password_reset_bound_both_grants_and_access_tokens() {
    let (addr, app) = spawn_server(true).await;
    let email = "oauth@tests.io";
    let (a, tokens) = user(&app, email).await;
    let client = reqwest::Client::new();
    let info = |token: &str| {
        client
            .get(format!("http://{addr}/api/auth/userinfo"))
            .bearer_auth(token)
    };
    let pending = approved_device(&app, &a, "openid").await;
    let (one, two) = tokio::join!(
        app.auth_org.exchange_device_token(&pending),
        app.auth_org.exchange_device_token(&pending)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let credentials = one.or(two).unwrap();
    let token = credentials["access_token"].as_str().unwrap();
    assert_eq!(
        json_at(info(token), 200).await,
        json!({"sub":a.principal_id})
    );
    assert_eq!(
        app.auth_org
            .authenticate_bearer(token, "/mcp")
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let mcp_pending = approved_device(&app, &a, "mcp").await;
    let mcp = app
        .auth_org
        .exchange_device_token(&mcp_pending)
        .await
        .unwrap();
    let mcp = mcp["access_token"].as_str().unwrap();
    json_at(info(mcp), 403).await;
    assert!(app.auth_org.authenticate_bearer(mcp, "/mcp").await.is_ok());
    assert!(
        app.auth_org
            .authenticate_bearer(mcp, "/mcp-suffix")
            .await
            .is_err()
    );
    let unclaimed = approved_device(&app, &a, "openid email").await;
    let auth = &app.auth_org;
    let reset_one = auth.request_password_reset(email).await.unwrap().unwrap();
    let reset_two = auth.request_password_reset(email).await.unwrap().unwrap();
    let new_password = "L0nger!Alternative2026";
    auth.confirm_password_reset(&reset_one, new_password)
        .await
        .unwrap();
    assert!(auth.confirm_password_reset(&reset_two, PASS).await.is_err());
    assert!(auth.exchange_device_token(&unclaimed).await.is_err());
    assert!(
        auth.authenticate_session(&tokens.session_token, None, false)
            .await
            .is_err()
    );
    assert!(auth.authenticate_bearer(mcp, "/mcp").await.is_err());
    assert!(auth.login(email, PASS).await.is_err());
    assert!(auth.login(email, new_password).await.is_ok());
    json_at(info(token), 401).await;
}

#[tokio::test]
async fn failed_deactivation_rolls_back_all_prior_organizations_and_credentials() {
    let (_, app) = spawn_server(true).await;
    let (a, tokens) = user(&app, "rollback@tests.io").await;
    let (one, _) = app.auth_org.create_org(&a, "First").await.unwrap();
    let (two, _) = app.auth_org.create_org(&a, "Second").await.unwrap();
    let a = context(&app, a.principal_id).await;
    // Deactivation visits organizations in encoded ID order. Make its first
    // removal valid, then force a failure while visiting the second.
    let first = if one.id.encode() < two.id.encode() {
        one.id
    } else {
        two.id
    };
    let (b, _) = user(&app, "alternate@tests.io").await;
    add(&app, &a, first, &b, OrgRole::Owner).await;
    let (_, pat) = app.auth_org.create_pat(&a, "active").await.unwrap();
    assert_eq!(
        app.auth_org.deactivate_me(&a).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    let fresh = app
        .auth_org
        .authenticate_bearer(&pat, "/api/v1/me")
        .await
        .unwrap();
    assert!(fresh.can_org(first, Action::OrgOwn));
    assert!(
        app.auth_org
            .authenticate_session(&tokens.session_token, None, false)
            .await
            .is_ok()
    );
    // Simulate a legacy deactivation that kept the membership row.
    app.deps
        .resources
        .soft_delete(KIND_USER, &b.principal_id.encode())
        .await
        .unwrap();
    assert_eq!(
        app.auth_org
            .remove_org_member(&fresh, first, a.principal_id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
}

#[tokio::test]
async fn organization_and_project_replays_recheck_access_and_return_current_records() {
    let (addr, app) = spawn_server(true).await;
    let (a, _) = user(&app, "creator@tests.io").await;
    let (_, pat) = app.auth_org.create_pat(&a, "client").await.unwrap();
    let client = reqwest::Client::new();
    let orgs = format!("http://{addr}/api/v1/orgs");
    let create = |url: &str, name: &str, key: &str| {
        client
            .post(url)
            .bearer_auth(&pat)
            .header("Idempotency-Key", key)
            .json(&json!({"name":name}))
    };
    let created = json_at(create(&orgs, "New", "key"), 201).await;
    assert_eq!(created["org"], created["organization"]);
    assert_eq!(created["project"], created["default_project"]);
    assert_eq!(created["membership"]["role"], "owner");
    assert_eq!(created["membership"]["user_id"], a.principal_id.encode());
    assert_eq!(json_at(create(&orgs, "Ignored", "key"), 200).await, created);
    json_at(create(&orgs, "Ignored", &"x".repeat(256)), 400).await;
    let org =
        PublicId::parse(IdKind::Organization, created["org"]["id"].as_str().unwrap()).unwrap();
    let projects = format!("{orgs}/{org}/projects");
    let first = json_at(create(&projects, "Original", "key"), 201).await;
    assert_ne!(first["id"], created["project"]["id"]);
    let id = first["id"].as_str().unwrap();
    json_at(
        client
            .patch(format!("{projects}/{id}"))
            .bearer_auth(&pat)
            .json(&json!({"name":"Renamed"})),
        200,
    )
    .await;
    let replay = json_at(create(&projects, "Retry", "key"), 200).await;
    assert_eq!(replay["project"]["name"], "Renamed");
    assert_eq!(replay["id"], id);
    let (b, _) = user(&app, "peer@tests.io").await;
    let a = context(&app, a.principal_id).await;
    add(&app, &a, org, &b, OrgRole::Owner).await;
    let b = context(&app, b.principal_id).await;
    let (other, created) = app
        .auth_org
        .create_project_once(&b, org, "Independent", Some("key"))
        .await
        .unwrap();
    assert!(created);
    assert_ne!(other.id.encode(), id);
    app.auth_org
        .remove_org_member(&b, org, a.principal_id)
        .await
        .unwrap();
    json_at(create(&orgs, "Retry", "key"), 404).await;
    json_at(create(&projects, "Retry", "key"), 403).await;
    assert_eq!(
        app.auth_org
            .list_visible_projects(&b, org)
            .await
            .unwrap()
            .len(),
        3
    );
}

#[path = "access_deletion.rs"]
mod deletion;

#[tokio::test]
async fn anonymous_limits_follow_the_account_and_reject_unbounded_identifiers() {
    let (addr, app) = spawn_server(true).await;
    let client = reqwest::Client::new();
    let post = |path: &str, body: Value| {
        client
            .post(format!("http://{addr}/api/auth/{path}"))
            .json(&body)
            .send()
    };
    let login = |email: &str| post("login", json!({"email":email, "password":"wrong"}));
    // Together, because the limit refills while a rejected login is held back.
    for reply in futures::future::join_all((0..10).map(|_| login("mark@kk.example"))).await {
        assert_eq!(reply.unwrap().status(), 401);
    }
    // U+212A lowercases to an ASCII k and names the same account.
    let respelled = login("MAR\u{212a}@kk.example").await.unwrap();
    assert_eq!(respelled.status(), 429);
    assert!(respelled.headers().contains_key("retry-after"));

    let long = "x".repeat(4096);
    for path in ["login", "signup", "password-reset/request"] {
        let body = json!({"email":format!("{long}@example.org"), "password":"wrong"});
        assert_eq!(post(path, body).await.unwrap().status(), 400);
    }
    for body in [
        json!({"client_id":long, "scope":"mcp"}),
        json!({"client_id":"cli", "scope":"mcp ".repeat(1024)}),
    ] {
        assert_eq!(post("device/code", body).await.unwrap().status(), 400);
    }
    let flows = app
        .deps
        .resources
        .list(KIND_DEVICE_FLOW, None, None, None, true);
    assert!(flows.await.unwrap().is_empty());
}

/// A mail provider that never answers.
struct StalledEmail;

#[async_trait::async_trait]
impl cobordum_ports::observability::EmailPort for StalledEmail {
    async fn send_email(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> cobordum_domain::error::DomainResult<()> {
        std::future::pending().await
    }
}

#[derive(Default)]
struct CountingHasher(std::sync::atomic::AtomicUsize);

impl cobordum_ports::crypto::PasswordHasherPort for CountingHasher {
    fn hash_password(&self, password: &str) -> cobordum_domain::error::DomainResult<String> {
        Argon2idPasswordHasher.hash_password(password)
    }
    fn verify_password(
        &self,
        password: &str,
        hash: &str,
    ) -> cobordum_domain::error::DomainResult<bool> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Argon2idPasswordHasher.verify_password(password, hash)
    }
}

#[tokio::test]
async fn login_and_password_reset_do_not_reveal_which_accounts_exist() {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let hasher = Arc::new(CountingHasher::default());
    let (addr, app) = spawn_server_with(true, store, |deps| {
        deps.email = Arc::new(StalledEmail);
        deps.password_hasher = hasher.clone();
    })
    .await;
    let (known, _) = user(&app, "known@example.org").await;
    let client = reqwest::Client::new();
    let post = |path: &str, body: Value| {
        client
            .post(format!("http://{addr}/api/auth/{path}"))
            .timeout(std::time::Duration::from_secs(10))
            .json(&body)
            .send()
    };
    let mut replies = Vec::new();
    for email in ["known@example.org", "unknown@example.org"] {
        let started = std::time::Instant::now();
        let login = post("login", json!({"email": email, "password": "wrong"}))
            .await
            .unwrap();
        assert_eq!(login.status(), 401);
        let took = started.elapsed();
        assert!(took.as_millis() >= 1000, "{email} answered after {took:?}");
        let login: Value = login.json().await.unwrap();
        let reset = post("password-reset/request", json!({"email": email}))
            .await
            .expect("the response must not wait for the mail provider");
        assert_eq!(reset.status(), 202);
        replies.push((
            login["code"].clone(),
            login["error"].clone(),
            reset.text().await.unwrap(),
        ));
    }
    assert_eq!(replies[0], replies[1]);

    // Made-up addresses must not use up the password checks of real accounts.
    let checks = || hasher.0.load(std::sync::atomic::Ordering::SeqCst);
    let before = checks();
    let flood = futures::future::join_all((0..60).map(|i| {
        let email = format!("made-up-{i}@example.org");
        post("login", json!({"email": email, "password": "wrong"}))
    }));
    let valid = post(
        "login",
        json!({"email": "known@example.org", "password": PASS}),
    );
    let (flood, valid) = tokio::join!(flood, valid);
    assert_eq!(valid.unwrap().status(), 200);
    assert!(
        flood
            .into_iter()
            .all(|reply| reply.unwrap().status() == 401)
    );
    assert_eq!(checks() - before, 1);
    // The request for the known account is still carried out.
    let id = known.principal_id.encode();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let audit = app.audit.list(None, 0, 100).await.unwrap();
            if audit.iter().any(|entry| {
                entry.action == "auth.password_reset_requested"
                    && entry.resource_id.as_ref() == Some(&id)
            }) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

/// A mail provider that is down.
struct FailingEmail;

#[async_trait::async_trait]
impl cobordum_ports::observability::EmailPort for FailingEmail {
    async fn send_email(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> cobordum_domain::error::DomainResult<()> {
        Err(cobordum_domain::error::DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "down",
        ))
    }
}

#[tokio::test]
async fn an_invitation_whose_email_fails_is_returned_and_can_be_used() {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let (_, app) = spawn_server_with(true, store, |deps| deps.email = Arc::new(FailingEmail)).await;
    let (admin, org, _) = owner(&app).await;
    let (guest, _) = user(&app, "guest@example.org").await;
    let invited = app
        .auth_org
        .create_invitation(&admin, org, "guest@example.org", OrgRole::Member)
        .await
        .unwrap();
    assert!(invited.email_failed);
    assert_eq!(json!(invited)["email_failed"], true);
    let row = app
        .deps
        .resources
        .get(KIND_INVITATION, &invited.id.encode())
        .await
        .unwrap()
        .unwrap();
    assert!(row.payload.get("email_failed").is_none());
    app.auth_org
        .respond_invitation(&guest, invited.id, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_long_display_name_is_refused_and_an_old_one_does_not_break_paging() {
    let (addr, app) = spawn_server(true).await;
    let (admin, org, _) = owner(&app).await;
    let long = "n".repeat(1500);
    let refused = app
        .auth_org
        .create_user_with_password("long@example.org", "Str0ng!Passw0rd#2026", &long)
        .await;
    let error = refused.unwrap_err();
    assert!(error.message.contains("display_name"), "{error:?}");

    let (guest, _) = user(&app, "guest@example.org").await;
    let invited = app
        .auth_org
        .create_invitation(&admin, org, "guest@example.org", OrgRole::Member)
        .await
        .unwrap();
    app.auth_org
        .respond_invitation(&guest, invited.id, true)
        .await
        .unwrap();
    let store = &app.deps.resources;
    let memberships = store
        .list(KIND_ORG_MEMBER, Some(&org.encode()), None, None, false)
        .await
        .unwrap();
    for mut row in memberships {
        row.payload["display_name"] = json!(long);
        store.upsert(row).await.unwrap();
    }
    let (_, key) = app
        .auth_org
        .create_org_api_key(&admin, org, "reader", OrgRole::Admin)
        .await
        .unwrap();
    let get = async |cursor: &str| {
        let url = format!("http://{addr}/api/v1/orgs/{org}/members?sort=-name&limit=1{cursor}");
        json_at(reqwest::Client::new().get(url).bearer_auth(&key), 200).await
    };
    let first = get("").await;
    let second = get(&format!(
        "&cursor={}",
        first["next_cursor"].as_str().unwrap()
    ))
    .await;
    assert_ne!(first["data"][0]["user_id"], second["data"][0]["user_id"]);
    assert!(second["next_cursor"].is_null());
}
