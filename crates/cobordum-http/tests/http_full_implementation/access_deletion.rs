use super::*;
use cobordum_app::platform_service::{KIND_MACHINE_GRANT, KIND_POOL_GRANT};
use cobordum_app::secret_skill_memory_service::{
    KIND_MEMORY_STORE, KIND_SECRET, KIND_SECRET_GRANT, KIND_SECRET_VERSION,
};
use cobordum_domain::agent_config::{ConfigSourceFormat, MemoryStoreAccess};
use cobordum_domain::execution::AgentState;
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use std::collections::BTreeMap;

async fn secret(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    scope: SecretOwnerKind,
    project: Option<PublicId>,
) -> PublicId {
    app.secret_skill_memory
        .create_secret(
            ctx,
            org,
            "scoped",
            SecretKind::Generic,
            scope,
            project,
            BTreeMap::from([("value".to_owned(), "fixture".to_owned())]),
            json!({}),
        )
        .await
        .unwrap()
        .id
}

async fn present(app: &Application, kind: &str, id: impl ToString) -> bool {
    app.deps
        .resources
        .get(kind, &id.to_string())
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn membership_withdrawal_erases_only_owned_secrets_and_account_deletion_releases_email() {
    let (_, app) = spawn_server(true).await;
    let (a, org, _) = owner(&app).await;
    let (other, other_org, _) = owner(&app).await;
    let email = "leaver@tests.io";
    let (b, tokens) = user(&app, email).await;
    add(&app, &a, org, &b, OrgRole::Member).await;
    add(&app, &other, other_org, &b, OrgRole::Member).await;
    let b = context(&app, b.principal_id).await;
    let mine = secret(&app, &b, org, SecretOwnerKind::User, None).await;
    let kept = secret(&app, &b, other_org, SecretOwnerKind::User, None).await;
    let admin = secret(&app, &a, org, SecretOwnerKind::User, None).await;
    let (_, pat) = app.auth_org.create_pat(&b, "leaving").await.unwrap();
    app.auth_org
        .remove_org_member(&a, org, b.principal_id)
        .await
        .unwrap();
    assert!(!present(&app, KIND_SECRET, mine).await);
    assert!(!present(&app, KIND_SECRET_VERSION, format!("{mine}:1")).await);
    assert!(present(&app, KIND_SECRET, kept).await);
    assert!(present(&app, KIND_SECRET, admin).await);
    app.auth_org.deactivate_me(&b).await.unwrap();
    assert!(!present(&app, KIND_SECRET, kept).await);
    assert!(present(&app, KIND_SECRET, admin).await);
    assert!(
        app.auth_org
            .authenticate_bearer(&pat, "/api/v1/me")
            .await
            .is_err()
    );
    assert!(
        app.auth_org
            .authenticate_session(&tokens.session_token, None, false)
            .await
            .is_err()
    );
    let (replacement, _) = user(&app, email).await;
    assert_ne!(replacement.principal_id, b.principal_id);
    assert!(replacement.org_roles.is_empty());
}

#[tokio::test]
async fn deleting_a_project_archives_agents_cancels_work_and_preserves_shared_resources() {
    let (addr, app) = spawn_server(true).await;
    let (a, org, p) = owner(&app).await;
    let sibling = app
        .auth_org
        .create_project(&a, org, "Sibling")
        .await
        .unwrap()
        .id;
    let scoped = secret(&app, &a, org, SecretOwnerKind::Project, Some(p)).await;
    let shared = secret(&app, &a, org, SecretOwnerKind::Org, None).await;
    let memory = &app.secret_skill_memory;
    for target in [p, sibling] {
        memory
            .grant_secret_to_project(&a, org, shared, target)
            .await
            .unwrap();
    }
    let store = memory
        .create_memory_store(&a, org, p, "work", "", MemoryStoreAccess::ReadWrite)
        .await
        .unwrap();
    memory
        .write_memory_file_cas(store.id, "note", "private".into(), None, false)
        .await
        .unwrap();
    let (machine, _, daemon) = app
        .platform
        .create_machine_and_daemon_token(&a, org, "worker")
        .await
        .unwrap();
    let (g1, g2) = tokio::join!(
        app.platform
            .grant_machine_access(&a, org, p, machine.id, json!({})),
        app.platform
            .grant_machine_access(&a, org, p, machine.id, json!({})),
    );
    let (x, y) = (g1.unwrap(), g2.unwrap());
    assert_ne!(x.1, y.1);
    assert_eq!(x.0.id, y.0.id);
    PublicId::parse(IdKind::ProjectMachineGrant, &x.0.id).unwrap();
    let (other, _) = app
        .platform
        .grant_machine_access(&a, org, sibling, machine.id, json!({}))
        .await
        .unwrap();
    assert!(
        app.platform
            .revoke_machine_grant(&a, org, p, KIND_MACHINE_GRANT, &other.id)
            .await
            .is_err()
    );
    let config = app
        .agent_runtime
        .create_agent_config(
            &a,
            org,
            p,
            "instruction: fixture\nmodel: {provider_config: local-ollama, name: test}\n",
            ConfigSourceFormat::Yaml,
        )
        .await
        .unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&a, org, p, config.id, None, None, None, None, false)
        .await
        .unwrap();
    let (input, _, _) = app
        .agent_runtime
        .send_input_with_options(
            &a,
            org,
            p,
            agent.id,
            vec![ContentBlock::Text {
                text: "Later".to_owned(),
                metadata: None,
            }],
            AgentInputDeliveryMode::Queued,
            None,
            false,
            Some(app.deps.clock.now() + chrono::Duration::days(1)),
            false,
        )
        .await
        .unwrap();
    let (b, _) = user(&app, "member@tests.io").await;
    add(&app, &a, org, &b, OrgRole::Member).await;
    let b = context(&app, b.principal_id).await;
    app.auth_org
        .set_project_role(&a, org, p, b.principal_id, ProjectRole::Admin)
        .await
        .unwrap();
    let (_, forbidden) = app.auth_org.create_pat(&b, "member").await.unwrap();
    let (_, admin) = app.auth_org.create_pat(&a, "admin").await.unwrap();
    let client = reqwest::Client::new();
    let uri = format!("http://{addr}/api/v1/orgs/{org}/projects/{p}");
    json_at(client.delete(&uri).bearer_auth(forbidden), 403).await;
    assert_eq!(
        app.agent_runtime
            .get_agent_internal(agent.id)
            .await
            .unwrap()
            .state,
        AgentState::Active
    );
    let status = client
        .delete(&uri)
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status.as_u16(), 204);
    assert!(!present(&app, KIND_PROJECT, p).await);
    assert!(present(&app, KIND_PROJECT, sibling).await);
    assert_eq!(
        app.agent_runtime
            .get_agent_internal(agent.id)
            .await
            .unwrap()
            .state,
        AgentState::Archived
    );
    let input = app
        .deps
        .resources
        .get(KIND_AGENT_INPUT, &input.id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(input.state.as_deref(), Some("canceled"));
    assert!(!present(&app, KIND_SECRET, scoped).await);
    assert!(present(&app, KIND_SECRET, shared).await);
    assert!(!present(&app, KIND_MEMORY_STORE, store.id).await);
    assert!(
        app.deps
            .memory_files
            .read_file(store.id, "note")
            .await
            .unwrap()
            .is_none()
    );
    assert!(!present(&app, KIND_MACHINE_GRANT, &x.0.id).await);
    assert!(present(&app, KIND_MACHINE_GRANT, &other.id).await);
    assert!(present(&app, KIND_MACHINE, machine.id).await);
    assert!(
        app.auth_org
            .authenticate_bearer(&daemon, "/api/v1/daemon/bootstrap")
            .await
            .is_ok()
    );
    let grants = app
        .deps
        .resources
        .list(KIND_SECRET_GRANT, Some(&org.encode()), None, None, false)
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].project_id, Some(sibling.encode()));
    assert!(
        !context(&app, b.principal_id)
            .await
            .can_project(org, p, Action::ProjectRead)
    );
    assert!(
        app.platform
            .grant_machine_access(&a, org, p, machine.id, json!({}))
            .await
            .is_err()
    );
    app.delete_organization(&a, org).await.unwrap();
    assert!(!present(&app, KIND_SECRET, shared).await);
    assert!(!present(&app, KIND_MACHINE, machine.id).await);
    assert!(!present(&app, KIND_PROJECT, sibling).await);
    assert!(
        app.auth_org
            .authenticate_bearer(&daemon, "/api/v1/daemon/bootstrap")
            .await
            .is_err()
    );
    assert_eq!(
        app.agent_runtime
            .get_agent_internal(agent.id)
            .await
            .unwrap()
            .state,
        AgentState::Archived
    );
}

#[tokio::test]
async fn pool_grants_are_scoped_and_undeleted_provider_resources_block_teardown() {
    use cobordum_app::platform_service::KIND_MACHINE_POOL;
    let (_, app) = spawn_server(true).await;
    let (a, org, p) = owner(&app).await;
    let (machine, _, _) = app
        .platform
        .create_machine_and_daemon_token(&a, org, "machine")
        .await
        .unwrap();
    let mut row = app
        .deps
        .resources
        .get(KIND_MACHINE, &machine.id.encode())
        .await
        .unwrap()
        .unwrap();
    let pool = PublicId::new(IdKind::MachinePool);
    let mut pool_row = row.clone();
    pool_row.id = pool.encode();
    pool_row.kind = KIND_MACHINE_POOL.to_owned();
    pool_row.payload = json!({
        "id":pool,"org_id":org,"name":"fixture","provider":"e2b","provider_config":{},
        "created_at":row.created_at,"updated_at":row.updated_at
    });
    app.deps.resources.upsert(pool_row).await.unwrap();
    let (grant, _) = app
        .platform
        .grant_machine_access(&a, org, p, pool, json!({"enabled":false}))
        .await
        .unwrap();
    PublicId::parse(IdKind::ProjectMachinePoolGrant, &grant.id).unwrap();
    assert_eq!(grant.state.as_deref(), Some("disabled"));
    let edited = app
        .platform
        .edit_pool_grant(&a, org, p, &grant.id, &json!({"enabled":true}))
        .await
        .unwrap();
    assert_eq!(edited["enabled"], true);
    assert!(
        app.platform
            .edit_pool_grant(&a, org, p, &grant.id, &json!({"project_id":pool}))
            .await
            .is_err()
    );
    app.platform
        .revoke_machine_grant(&a, org, p, KIND_POOL_GRANT, &grant.id)
        .await
        .unwrap();
    assert!(
        app.platform
            .edit_pool_grant(&a, org, p, &grant.id, &json!({"enabled":true}))
            .await
            .is_err()
    );
    row.project_id = Some(p.encode());
    row.payload["kind"] = json!("pool");
    app.deps.resources.upsert(row).await.unwrap();
    assert_eq!(
        app.platform
            .grant_machine_access(&a, org, p, machine.id, json!({}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        app.delete_project(&a, org, p).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        app.delete_organization(&a, org).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert!(present(&app, KIND_PROJECT, p).await);
    assert!(present(&app, KIND_MACHINE, machine.id).await);
}
