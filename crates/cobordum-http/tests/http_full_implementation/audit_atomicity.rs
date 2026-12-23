//! A sensitive change and its audit entry must commit together.
use super::*;
use cobordum_app::platform_service::{
    KIND_MACHINE_GRANT, KIND_MACHINE_POOL, KIND_MODEL_GRANT, KIND_POOL_GRANT,
};
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::error::{DomainResult, ErrorCode};
use cobordum_domain::rbac::{AuthContext, OrgRole, ProjectRole};
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Debug;

const PASS: &str = "Str0ng!Passw0rd#2026";

struct Fixture {
    app: Application,
    db: sqlx::SqlitePool,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("audit.db").display());
        let store = Arc::new(UnifiedSqlStore::connect(&url).await.unwrap());
        let (_, app) = spawn_server_with_store(true, store).await;
        // A second connection could still know a dropped trigger and refuse to
        // create it again.
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        Self { app, db, _dir: dir }
    }

    async fn snapshot(&self) -> Vec<(String, String, Option<String>, String, Option<String>)> {
        sqlx::query_as(
            "SELECT kind, id, state, payload, deleted_at FROM resources ORDER BY kind, id",
        )
        .fetch_all(&self.db)
        .await
        .unwrap()
    }

    async fn actions(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT action FROM audit_entries ORDER BY sequence")
            .fetch_all(&self.db)
            .await
            .unwrap()
    }

    /// Run a change while the audit table rejects entries, then again.
    async fn check<T: Debug>(&self, action: &str, change: impl AsyncFn() -> DomainResult<T>) -> T {
        let (rows, entries) = (self.snapshot().await, self.actions().await);
        sqlx::query(
            "CREATE TRIGGER reject_audit BEFORE INSERT ON audit_entries
             BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
        )
        .execute(&self.db)
        .await
        .unwrap();
        let err = change().await.expect_err(action);
        assert_eq!(err.code, ErrorCode::InternalError, "{action}: {err}");
        assert_eq!(self.snapshot().await, rows, "{action} left a change");
        sqlx::query("DROP TRIGGER reject_audit")
            .execute(&self.db)
            .await
            .unwrap();
        let value = change().await.expect(action);
        let recorded = self.actions().await;
        assert_eq!(recorded[..entries.len()], entries);
        assert_eq!(recorded[entries.len()..], [action]);
        value
    }

    async fn context(&self, user: PublicId) -> AuthContext {
        self.app
            .auth_org
            .build_auth_context(PrincipalKind::User, user, true)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn account_and_access_changes_roll_back_without_their_audit_entry() {
    let f = Fixture::new().await;
    let auth = &f.app.auth_org;
    f.check("auth.signup_requested", async || {
        auth.signup_request("new@example.org").await
    })
    .await;
    let owner = f
        .check("auth.user_created", async || {
            auth.create_user_with_password("owner@example.org", PASS, "Owner")
                .await
        })
        .await
        .user
        .id;
    f.check("auth.login", async || {
        auth.login("owner@example.org", PASS).await
    })
    .await;
    let ctx = f.context(owner).await;
    let (org, project) = f
        .check("org.created", async || {
            auth.create_org(&ctx, "Audited").await
        })
        .await;
    let (org, project) = (org.id, project.id);
    let ctx = f.context(owner).await;
    f.check("project.created", async || {
        auth.create_project(&ctx, org, "Second").await
    })
    .await;
    f.check("project.renamed", async || {
        auth.rename_project(&ctx, org, project, "Renamed").await
    })
    .await;
    let (pat, _) = f
        .check("auth.pat_created", async || {
            auth.create_pat(&ctx, "pat").await
        })
        .await;
    f.check("auth.pat_revoked", async || {
        auth.revoke_pat(&ctx, pat.id).await
    })
    .await;
    let (key, _) = f
        .check("auth.org_api_key_created", async || {
            auth.create_org_api_key(&ctx, org, "key", OrgRole::Member)
                .await
        })
        .await;
    f.check("auth.org_api_key_updated", async || {
        auth.update_org_api_key(&ctx, org, key.id, Some("renamed".into()), None)
            .await
    })
    .await;
    f.check("auth.org_api_key_revoked", async || {
        auth.revoke_org_api_key(&ctx, org, key.id).await
    })
    .await;

    let member = auth
        .create_user_with_password("member@example.org", PASS, "Member")
        .await
        .unwrap()
        .user
        .id;
    let member_ctx = f.context(member).await;
    let invite = async || {
        auth.create_invitation(&ctx, org, "member@example.org", OrgRole::Member)
            .await
    };
    let invitation = f.check("rbac.invitation_created", invite).await;
    f.check("rbac.invitation_deleted", async || {
        auth.delete_invitation(&ctx, org, invitation.id).await
    })
    .await;
    let invitation = invite().await.unwrap();
    f.check("rbac.invitation_declined", async || {
        auth.respond_invitation(&member_ctx, invitation.id, false)
            .await
    })
    .await;
    let invitation = invite().await.unwrap();
    f.check("rbac.invitation_accepted", async || {
        auth.respond_invitation(&member_ctx, invitation.id, true)
            .await
    })
    .await;
    f.check("rbac.member_role_updated", async || {
        auth.update_member_role(&ctx, org, member, OrgRole::Admin)
            .await
    })
    .await;
    f.check("rbac.project_role_set", async || {
        auth.set_project_role(&ctx, org, project, member, ProjectRole::Viewer)
            .await
    })
    .await;
    f.check("rbac.project_role_removed", async || {
        auth.remove_project_role(&ctx, org, project, member).await
    })
    .await;
    f.check("member.profile_updated", async || {
        auth.update_current_membership(&ctx, org, Some("Boss"), None)
            .await
    })
    .await;
    f.check("rbac.member_removed", async || {
        auth.remove_org_member(&ctx, org, member).await
    })
    .await;
    let token = f
        .check("auth.password_reset_requested", async || {
            auth.request_password_reset("member@example.org").await
        })
        .await
        .unwrap();
    f.check("auth.password_reset_completed", async || {
        auth.confirm_password_reset(&token, "An0ther!Passw0rd#2026")
            .await
    })
    .await;
    let member_ctx = f.context(member).await;
    f.check("auth.user_deactivated", async || {
        auth.deactivate_me(&member_ctx).await
    })
    .await;
}

#[tokio::test]
async fn secret_grant_and_deletion_changes_roll_back_without_their_audit_entry() {
    let f = Fixture::new().await;
    let auth = &f.app.auth_org;
    let secrets = &f.app.secret_skill_memory;
    let (user, _, org, project, _) = setup_user_org_project(&f.app, "owner@example.org").await;
    let org = PublicId::parse(IdKind::Organization, &org).unwrap();
    let project = PublicId::parse(IdKind::Project, &project).unwrap();
    let ctx = f.context(user).await;
    let value = |v: &str| BTreeMap::from([("value".to_owned(), v.to_owned())]);
    let secret = f
        .check("secret.created", async || {
            secrets
                .create_secret(
                    &ctx,
                    org,
                    "audited",
                    SecretKind::Generic,
                    SecretOwnerKind::Org,
                    None,
                    value("one"),
                    json!({}),
                )
                .await
        })
        .await
        .id;
    f.check("secret.updated", async || {
        secrets
            .patch_secret(&ctx, org, secret, Some("renamed"), None)
            .await
    })
    .await;
    f.check("secret.version_added", async || {
        secrets
            .rotate_secret(&ctx, org, secret, None, value("two"))
            .await
    })
    .await;
    let grant = f
        .check("grant.created", async || {
            secrets
                .grant_secret_to_project(&ctx, org, secret, project)
                .await
        })
        .await;
    f.check("grant.revoked", async || {
        secrets.revoke_grant(&ctx, org, secret, grant.id).await
    })
    .await;
    f.check("secret.deleted", async || {
        secrets.delete_secret(&ctx, org, secret).await
    })
    .await;

    let platform = &f.app.platform;
    let machine = f
        .check("daemon.token_minted", async || {
            platform
                .register_machine(&ctx, org, &json!({"display_name": "worker"}), true)
                .await
                .map(|registered| registered.machine.id)
        })
        .await;
    f.check("daemon.token_minted", async || {
        platform
            .issue_daemon_token(&ctx, org, machine, &json!({}))
            .await
    })
    .await;
    let direct = f
        .check("grant.created", async || {
            platform
                .grant_machine_access(&ctx, org, project, machine, json!({}))
                .await
                .map(|(row, _)| row.id)
        })
        .await;
    f.check("grant.revoked", async || {
        platform
            .revoke_machine_grant(&ctx, org, project, KIND_MACHINE_GRANT, &direct)
            .await
    })
    .await;
    let mut pool_row = f
        .app
        .deps
        .resources
        .get(KIND_MACHINE, &machine.encode())
        .await
        .unwrap()
        .unwrap();
    let pool = PublicId::new(IdKind::MachinePool);
    pool_row.id = pool.encode();
    pool_row.kind = KIND_MACHINE_POOL.to_owned();
    pool_row.payload = json!({
        "id":pool,"org_id":org,"name":"fixture","provider":"e2b","provider_config":{},
        "created_at":pool_row.created_at,"updated_at":pool_row.updated_at
    });
    f.app.deps.resources.upsert(pool_row).await.unwrap();
    let (pool_grant, _) = platform
        .grant_machine_access(&ctx, org, project, pool, json!({}))
        .await
        .unwrap();
    f.check("grant.updated", async || {
        platform
            .edit_pool_grant(
                &ctx,
                org,
                project,
                &pool_grant.id,
                &json!({"enabled":false}),
            )
            .await
    })
    .await;
    f.check("grant.revoked", async || {
        platform
            .revoke_machine_grant(&ctx, org, project, KIND_POOL_GRANT, &pool_grant.id)
            .await
    })
    .await;
    platform
        .grant_machine_access(&ctx, org, project, pool, json!({}))
        .await
        .unwrap();
    f.check("grant.revoked", async || {
        platform.delete_machine_pool(&ctx, org, pool).await
    })
    .await;
    let provider = platform
        .create_model_provider_config(
            &ctx,
            org,
            "models",
            cobordum_ports::model_provider::ModelApiFormat::OpenaiChatCompletions,
            cobordum_ports::model_provider::ModelApiVariant::Default,
            "http://127.0.0.1:8181",
            "none",
            None,
        )
        .await
        .unwrap();
    let model = platform
        .create_configured_model(&ctx, org, provider.id, "small", "small", true, None)
        .await
        .unwrap();
    let grant = f
        .check("grant.created", async || {
            platform
                .create_grant(&ctx, org, project, KIND_MODEL_GRANT, model.id, json!({}))
                .await
        })
        .await;
    f.check("grant.updated", async || {
        let patch = json!({"enabled":false});
        platform
            .update_model_grant(&ctx, org, project, &grant.id, &patch)
            .await
    })
    .await;
    f.check("grant.revoked", async || {
        platform
            .revoke_model_grant(&ctx, org, project, &grant.id)
            .await
    })
    .await;
    let (byo, token, _) = platform
        .create_machine_and_daemon_token(&ctx, org, "revoked")
        .await
        .unwrap();
    f.check("daemon.token_revoked", async || {
        platform
            .revoke_daemon_token(&ctx, org, byo.id, &token.encode())
            .await
    })
    .await;
    let (byo, token, _) = platform
        .create_machine_and_daemon_token(&ctx, org, "deleted")
        .await
        .unwrap();
    let (direct, _) = platform
        .grant_machine_access(&ctx, org, project, byo.id, json!({}))
        .await
        .unwrap();
    f.check("machine.deleted", async || {
        platform.delete_machine(&ctx, org, byo.id).await
    })
    .await;
    let details: String =
        sqlx::query_scalar("SELECT details FROM audit_entries ORDER BY sequence DESC LIMIT 1")
            .fetch_one(&f.db)
            .await
            .unwrap();
    let details: serde_json::Value = serde_json::from_str(&details).unwrap();
    assert_eq!(details["revoked"], json!([token, direct.id]));

    let store = secrets
        .create_memory_store(
            &ctx,
            org,
            project,
            "notes",
            "",
            MemoryStoreAccess::ReadWrite,
        )
        .await
        .unwrap()
        .id;
    f.check("memory_store.deleted", async || {
        secrets.delete_memory_store(&ctx, org, project, store).await
    })
    .await;
    f.check("project.deleted", async || {
        auth.delete_project(&ctx, org, project).await
    })
    .await;
    f.check("org.deleted", async || auth.delete_org(&ctx, org).await)
        .await;
}
