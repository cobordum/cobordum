//! Concurrency contracts across application instances and through HTTP.
use super::*;
use cobordum_app::secret_skill_memory_service::{
    KIND_MEMORY_STORE, KIND_SECRET, KIND_SECRET_GRANT, KIND_SECRET_VERSION, KIND_SKILL,
    KIND_SKILL_GRANT, MemoryStorePatch,
};
use cobordum_domain::agent_config::{ConfigSourceFormat, MemoryStoreAccess};
use cobordum_domain::error::ErrorCode;
use cobordum_domain::memory::{MAX_MEMORY_FILE_BYTES, content_digest};
use cobordum_domain::rbac::AuthContext;
use cobordum_domain::secret::{SecretKind, SecretOwnerKind};
use serde_json::{Value, json};
use std::collections::BTreeMap;

async fn owner(app: &Application) -> (AuthContext, PublicId, PublicId, String) {
    let (uid, pat, org, project, _) =
        setup_user_org_project(app, &format!("{}@example.org", Uuid::new_v4())).await;
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await
        .unwrap();
    (
        ctx,
        PublicId::parse(IdKind::Organization, &org).unwrap(),
        PublicId::parse(IdKind::Project, &project).unwrap(),
        pat,
    )
}

#[tokio::test]
async fn memory_http_preserves_counts_preconditions_and_directory_scope() {
    let (addr, app) = spawn_server(true).await;
    let (_, org, project, token) = owner(&app).await;
    let http = reqwest::Client::new();
    let base = format!("http://{addr}/api/v1/orgs/{org}/projects/{project}/memory-stores");
    let create = |name| {
        http.post(&base)
            .bearer_auth(&token)
            .json(&json!({"name": name}))
            .send()
    };
    let (a, b) = tokio::join!(create("docs"), create("docs"));
    let (a, b) = (a.unwrap(), b.unwrap());
    let (ok, conflict) = if a.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status(), 201);
    assert_eq!(conflict.status(), 409);
    let response: Value = ok.json().await.unwrap();
    let id = response["memory_store"]["id"].as_str().unwrap();
    assert_eq!(response["id"], id);
    assert_eq!(response["file_count"], 0);
    assert_eq!(response["org_id"], org.encode());
    let root = format!("{base}/{id}");
    assert_eq!(create("taken").await.unwrap().status(), 201);
    let patch = |name| {
        http.patch(&root)
            .bearer_auth(&token)
            .json(&json!({"name":name}))
            .send()
    };
    assert_eq!(patch("taken").await.unwrap().status(), 409);
    let first = format!("{root}/file?path=dir/a");
    let upload = |body: &'static str| http.put(&first).bearer_auth(&token).body(body).send();
    let (a, b) = tokio::join!(upload("left"), upload("right"));
    let (a, b) = (a.unwrap(), b.unwrap());
    let (ok, conflict) = if a.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status(), 200);
    assert_eq!(conflict.status(), 409);
    let digest = ok.json::<Value>().await.unwrap()["digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let detail = conflict.json::<Value>().await.unwrap();
    assert_eq!(detail["code"], "expected_digest_required");
    assert_eq!(detail["current_digest"], digest);
    let stale = http
        .delete(format!("{first}&expected_digest=wrong"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 409);
    assert_eq!(
        stale.json::<Value>().await.unwrap()["current_digest"],
        digest
    );
    let changed = format!("{first}&expected_digest={digest}");
    let (updated, deleted) = tokio::join!(
        http.put(&changed).bearer_auth(&token).body("new").send(),
        http.delete(&changed).bearer_auth(&token).send(),
    );
    let (updated, deleted) = (updated.unwrap(), deleted.unwrap());
    let expected = match (updated.status().as_u16(), deleted.status().as_u16()) {
        (200, 409) => 1,
        (409, 204) => 0,
        statuses => panic!("write and delete should have one winner: {statuses:?}"),
    };
    let big = vec![b'x'; MAX_MEMORY_FILE_BYTES];
    let actual_digest = content_digest(&big);
    let (put, rename) = tokio::join!(
        http.put(format!("{root}/file?path=dir/nested/b"))
            .bearer_auth(&token)
            .body(big)
            .send(),
        patch("renamed"),
    );
    let put = put.unwrap();
    assert_eq!(put.status(), 200);
    assert_eq!(put.json::<Value>().await.unwrap()["digest"], actual_digest);
    assert_eq!(rename.unwrap().status(), 200);
    let response = http
        .get(format!("{root}/file?path=dir/nested/b"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-cobordum-file-digest"], actual_digest);
    assert_eq!(response.headers()["etag"], format!("\"{actual_digest}\""));
    assert_eq!(response.headers()["content-disposition"], "attachment");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let invalid = http
        .patch(&root)
        .bearer_auth(&token)
        .json(&json!({"description": "💡".repeat(1025)}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 400);
    let current = http
        .get(&root)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(current["memory_store"]["name"], "renamed");
    assert_eq!(current["memory_store"]["file_count"], expected + 1);
    let listing = http
        .get(format!("{root}/files"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(listing["data"].as_array().unwrap().len(), 1);
    assert_eq!(listing["data"][0]["type"], "directory");
    assert_eq!(listing["data"][0]["path"], "dir");
    let nested = http
        .get(format!("{root}/files?path=/dir/nested/"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(nested["data"][0]["path"], "dir/nested/b");
    assert_eq!(nested["data"][0]["size_bytes"], MAX_MEMORY_FILE_BYTES);
    assert_eq!(nested["files"][0]["digest"], actual_digest);
    assert_eq!(
        http.delete(&root)
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    let store_id = PublicId::parse(IdKind::MemoryStore, id).unwrap();
    assert!(
        app.deps
            .memory_files
            .list_files(store_id, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(upload("late").await.unwrap().status(), 404);
    assert_eq!(patch("restored").await.unwrap().status(), 404);
}

fn payload(value: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("value".to_owned(), value.to_owned())])
}

#[tokio::test]
async fn version_and_grant_races_preserve_ownership() {
    let (_, app) = spawn_server(true).await;
    version_races(&app, &app).await;
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_MEMORY_DATABASE_URL"]
async fn memory_transactions_across_independent_pools() {
    let url = std::env::var("COBORDUM_TEST_MEMORY_DATABASE_URL").unwrap();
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
    version_races(&a, &b).await;
}

async fn version_races(app: &Application, peer: &Application) {
    let (ctx, org, project, _) = owner(app).await;
    let a = &app.secret_skill_memory;
    let b = &peer.secret_skill_memory;
    let secret = a
        .create_secret(
            &ctx,
            org,
            "shared",
            SecretKind::Generic,
            SecretOwnerKind::Org,
            None,
            payload("v1"),
            json!({}),
        )
        .await
        .unwrap();
    let sid = secret.id;
    let (left, right, patched) = tokio::join!(
        a.add_secret_version(&ctx, org, sid, payload("left")),
        b.add_secret_version(&ctx, org, sid, payload("right")),
        a.patch_secret(&ctx, org, sid, Some("renamed"), None),
    );
    let (left, right) = (
        left.unwrap().current_version_number,
        right.unwrap().current_version_number,
    );
    patched.unwrap();
    assert!(matches!((left, right), (2, 3) | (3, 2)));
    let stored = app
        .deps
        .resources
        .get(KIND_SECRET, &sid.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.payload["name"], "renamed");
    assert_eq!(stored.payload["current_version_number"], 3);
    let versions = peer
        .deps
        .resources
        .list(
            KIND_SECRET_VERSION,
            Some(&org.encode()),
            None,
            Some(&sid.encode()),
            false,
        )
        .await
        .unwrap();
    assert_eq!(versions.len(), 3);
    let (g1, g2) = tokio::join!(
        a.grant_secret_to_project(&ctx, org, sid, project),
        b.grant_secret_to_project(&ctx, org, sid, project)
    );
    let gid = g1.unwrap().id;
    assert_eq!(gid, g2.unwrap().id);
    assert_eq!(
        b.decrypt_project_accessible_secret(org, project, sid)
            .await
            .unwrap(),
        payload(if left == 3 { "left" } else { "right" })
    );
    // Both project-scoped MCP and source-scoped HTTP must revoke once.
    let (left, right) = tokio::join!(
        a.revoke_grant(&ctx, org, project, gid),
        b.revoke_grant(&ctx, org, sid, gid),
    );
    assert_ne!(left.is_ok(), right.is_ok());
    assert_eq!(left.and(right).unwrap_err().code, ErrorCode::NotFound);
    let renewed = a
        .grant_secret_to_project(&ctx, org, sid, project)
        .await
        .unwrap();
    assert_ne!(renewed.id, gid);
    let mut broken = app
        .deps
        .resources
        .get(KIND_SECRET_GRANT, &renewed.id.encode())
        .await
        .unwrap()
        .unwrap();
    broken.payload["project_id"] = json!(PublicId::new(IdKind::Project));
    app.deps.resources.upsert(broken).await.unwrap();
    assert_eq!(
        b.decrypt_project_accessible_secret(org, project, sid)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // Collision after the metadata write must roll back the metadata too.
    let mut existing = versions[0].clone();
    existing.id = format!("{sid}:4");
    peer.deps.resources.upsert(existing).await.unwrap();
    let err = a
        .add_secret_version(&ctx, org, sid, payload("collision"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(
        peer.deps
            .resources
            .get(KIND_SECRET, &sid.encode())
            .await
            .unwrap(),
        Some(stored)
    );
    b.delete_secret(&ctx, org, sid).await.unwrap();
    for kind in [KIND_SECRET_VERSION, KIND_SECRET_GRANT] {
        assert!(
            app.deps
                .resources
                .list(kind, Some(&org.encode()), None, Some(&sid.encode()), true)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        a.add_secret_version(&ctx, org, sid, payload("late"))
            .await
            .is_err()
    );

    let v1 = "---\nname: helper\n---\nfirst";
    let v2 = "---\nname: helper\n---\nsecond";
    let (one, two) = tokio::join!(
        a.create_or_update_skill(&ctx, org, SecretOwnerKind::Org, None, v1, v1.into()),
        b.create_or_update_skill(&ctx, org, SecretOwnerKind::Org, None, v2, v2.into()),
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    let id = one.id;
    assert_eq!(id, two.id);
    assert!(matches!(
        (one.current_revision_number, two.current_revision_number),
        (1, 2) | (2, 1)
    ));
    for (skill, body) in [(&one, v1), (&two, v2)] {
        let key = format!("skills/{id}/{}", skill.current_revision_id);
        let (bytes, digest) = peer.deps.blobs.get_blob(&key).await.unwrap().unwrap();
        assert_eq!(bytes.as_ref(), body.as_bytes());
        assert_eq!(digest, skill.archive_digest);
    }
    let (g1, g2) = tokio::join!(
        a.grant_skill_to_project(&ctx, org, id, project),
        b.grant_skill_to_project(&ctx, org, id, project)
    );
    assert_eq!(g1.unwrap().id, g2.unwrap().id);
    let config = app.agent_runtime.create_agent_config(&ctx, org, project,
        "instruction: test\nmodel: {provider_config: local-ollama, name: test}\nskills: [helper]\n",
        ConfigSourceFormat::Yaml).await.unwrap();
    let (agent, _) = app
        .agent_runtime
        .launch_agent(&ctx, org, project, config.id, None, None, None, None, false)
        .await
        .unwrap();
    assert_eq!(
        b.delete_skill(&ctx, org, id).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    app.agent_runtime
        .archive_agent(&ctx, org, project, agent.id)
        .await
        .unwrap();
    a.delete_skill(&ctx, org, id).await.unwrap();
    for skill in [&one, &two] {
        let key = format!("skills/{id}/{}", skill.current_revision_id);
        assert!(app.deps.blobs.get_blob(&key).await.unwrap().is_none());
    }
    assert!(
        peer.deps
            .resources
            .get(KIND_SKILL, &id.encode())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        app.deps
            .resources
            .list(
                KIND_SKILL_GRANT,
                Some(&org.encode()),
                None,
                Some(&id.encode()),
                true
            )
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        b.update_skill(&ctx, org, id, v1).await.unwrap_err().code,
        ErrorCode::NotFound
    );

    let (store_a, store_b) = tokio::join!(
        a.create_memory_store(&ctx, org, project, "work", "", MemoryStoreAccess::ReadWrite),
        b.create_memory_store(&ctx, org, project, "work", "", MemoryStoreAccess::ReadWrite)
    );
    let (store, err) = if store_a.is_ok() {
        (store_a, store_b)
    } else {
        (store_b, store_a)
    };
    assert_eq!(err.unwrap_err().code, ErrorCode::Conflict);
    let store = store.unwrap();
    let (write, update) = tokio::join!(
        a.write_memory_file_cas(store.id, "/doc", "test".into(), None, false),
        b.patch_memory_store(
            &ctx,
            org,
            project,
            store.id,
            MemoryStorePatch {
                description: Some("saved".into()),
                ..Default::default()
            }
        )
    );
    write.unwrap();
    update.unwrap();
    let saved = app
        .deps
        .resources
        .get(KIND_MEMORY_STORE, &store.id.encode())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.payload["file_count"], 1);
    assert_eq!(saved.payload["description"], "saved");
    revoked_writer(app, peer, &ctx, org, project, store.id).await;
    provider_references(app, peer, &ctx, org).await;
}

// A request may authenticate before the project administrator removes write
// access. Both kinds of file mutation must recheck inside the transaction.
async fn revoked_writer(
    app: &Application,
    peer: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: PublicId,
    store: PublicId,
) {
    use cobordum_domain::rbac::{OrgRole, ProjectRole};
    let (writer, _, _, _) = owner(peer).await;
    let email = peer.auth_org.get_me(&writer).await.unwrap().email;
    let inv = app
        .auth_org
        .create_invitation(ctx, org, &email, OrgRole::Member)
        .await
        .unwrap();
    peer.auth_org
        .respond_invitation(&writer, inv.id, true)
        .await
        .unwrap();
    let user = writer.principal_id;
    app.auth_org
        .set_project_role(ctx, org, project, user, ProjectRole::Developer)
        .await
        .unwrap();
    let stale = peer
        .auth_org
        .build_auth_context(PrincipalKind::User, user, true)
        .await
        .unwrap();
    let service = &peer.secret_skill_memory;
    let (_, hash) = service
        .write_project_file(&stale, org, project, store, "edit", "first".into(), None)
        .await
        .unwrap();
    app.auth_org
        .set_project_role(ctx, org, project, user, ProjectRole::Viewer)
        .await
        .unwrap();
    let update = service
        .write_project_file(
            &stale,
            org,
            project,
            store,
            "edit",
            "second".into(),
            Some(&hash),
        )
        .await;
    let deletion = service
        .delete_project_file(&stale, org, project, store, "edit", Some(&hash))
        .await;
    assert_eq!(update.unwrap_err().code, ErrorCode::Forbidden);
    assert_eq!(deletion.unwrap_err().code, ErrorCode::Forbidden);
    assert_eq!(
        service.read_memory_file(store, "edit").await.unwrap().1,
        hash
    );
}

async fn provider_references(
    app: &Application,
    peer: &Application,
    ctx: &AuthContext,
    org: PublicId,
) {
    let secret = app
        .secret_skill_memory
        .create_secret(
            ctx,
            org,
            "credentials",
            SecretKind::Generic,
            SecretOwnerKind::Org,
            None,
            payload("example"),
            json!({}),
        )
        .await
        .unwrap();
    let config = json!({
        "name": "local-test",
        "api_format": "ollama-native",
        "auth_kind": "bearer_token",
        "base_url": "http://127.0.0.1:12345",
        "fallback_credential_secret_ids": [secret.id]
    });
    let provider = peer
        .platform
        .save_provider(ctx, org, None, &config)
        .await
        .unwrap();
    assert_eq!(
        app.secret_skill_memory
            .delete_secret(ctx, org, secret.id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    peer.platform
        .save_provider(
            ctx,
            org,
            Some(provider.id),
            &json!({"fallback_credential_secret_ids":[], "secret_headers":{"X-Private":secret.id}}),
        )
        .await
        .unwrap();
    assert_eq!(
        app.secret_skill_memory
            .delete_secret(ctx, org, secret.id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    peer.platform
        .save_provider(ctx, org, Some(provider.id), &json!({"secret_headers":{}}))
        .await
        .unwrap();
    let patch = json!({"credential_secret_id":secret.id});
    let (deletion, update) = tokio::join!(
        app.secret_skill_memory.delete_secret(ctx, org, secret.id),
        peer.platform
            .save_provider(ctx, org, Some(provider.id), &patch),
    );
    assert_ne!(deletion.is_ok(), update.is_ok());
    let live = app
        .deps
        .resources
        .get(KIND_SECRET, &secret.id.encode())
        .await
        .unwrap()
        .is_some();
    assert_eq!(live, update.is_ok());
}

#[tokio::test]
async fn daemon_archives_bind_machine_tenant_and_exact_revision() {
    let (addr, app) = spawn_server(true).await;
    let (ctx, org, _, pat) = owner(&app).await;
    let http = reqwest::Client::new();
    let service = &app.secret_skill_memory;
    let v1 = "---\nname: build\n---\nv1";
    let v2 = "---\nname: build\n---\nv2";
    let skill = service
        .create_or_update_skill(&ctx, org, SecretOwnerKind::Org, None, v1, v1.into())
        .await
        .unwrap();
    let prior = skill.current_revision_id;
    let current = service.update_skill(&ctx, org, skill.id, v2).await.unwrap();
    let machine = http
        .post(format!("http://{addr}/api/v1/orgs/{org}/machines"))
        .bearer_auth(&pat)
        .json(&json!({"name":"test-machine"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let mid = PublicId::parse(IdKind::Machine, machine["machine"]["id"].as_str().unwrap()).unwrap();
    let daemon = machine["daemon_token"].as_str().unwrap();
    let token = |skill, rev, machine| {
        let (sig, exp) = service
            .sign_skill_download_token(skill, rev, machine)
            .unwrap();
        format!("{sig}:{exp}")
    };
    let url = |skill, rev| {
        format!("http://{addr}/api/v1/daemon/skills/{skill}/archive?revision_id={rev}")
    };
    let header = "X-Skill-Download-Token";
    let download = |id, rev, token: String| {
        http.get(url(id, rev))
            .bearer_auth(daemon)
            .header(header, token)
            .send()
    };
    let original = token(skill.id, prior, mid);
    let response = download(skill.id, prior, original.clone()).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["x-cobordum-archive-digest"],
        skill.archive_digest
    );
    assert_eq!(response.text().await.unwrap(), v1);
    // Neither a daemon token alone nor a query-supplied machine ID establishes both credentials.
    assert_eq!(
        http.get(url(skill.id, prior))
            .bearer_auth(daemon)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{}&machine_id={mid}", url(skill.id, prior)))
            .header(header, &original)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        download(skill.id, current.current_revision_id, original)
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        download(
            skill.id,
            prior,
            token(skill.id, prior, PublicId::new(IdKind::Machine))
        )
        .await
        .unwrap()
        .status(),
        401
    );
    // A valid request for a missing revision must never receive newer bytes.
    let absent = PublicId::new(IdKind::SkillRevision);
    assert_eq!(
        download(skill.id, absent, token(skill.id, absent, mid))
            .await
            .unwrap()
            .status(),
        404
    );

    let (other, other_org, _, _) = owner(&app).await;
    for (owner, scope, kind) in [
        (&other, other_org, SecretOwnerKind::Org),
        (&ctx, org, SecretOwnerKind::User),
    ] {
        let invisible = service
            .create_or_update_skill(owner, scope, kind, None, v1, v1.into())
            .await
            .unwrap();
        let rev = invisible.current_revision_id;
        assert_eq!(
            download(invisible.id, rev, token(invisible.id, rev, mid))
                .await
                .unwrap()
                .status(),
            404
        );
    }
}

#[tokio::test]
async fn private_skills_and_ambiguous_owners_are_excluded() {
    use cobordum_domain::rbac::OrgRole;
    let (addr, app) = spawn_server(true).await;
    let (ctx, org, project, pat) = owner(&app).await;
    let (guest, _, _, guest_pat) = owner(&app).await;
    let email = app.auth_org.get_me(&guest).await.unwrap().email;
    let inv = app
        .auth_org
        .create_invitation(&ctx, org, &email, OrgRole::Member)
        .await
        .unwrap();
    app.auth_org
        .respond_invitation(&guest, inv.id, true)
        .await
        .unwrap();
    let http = reqwest::Client::new();
    let base = format!("http://{addr}/api/v1/orgs/{org}");
    let md = "---\nname: scoped\n---\nprivate";
    for (resource, body) in [
        (
            "skills",
            json!({"skill_md":md,"owner_kind":"user","owner_project_id":project}),
        ),
        (
            "secrets",
            json!({"name":"private","owner_kind":"user","owner_project_id":project,"payload":{"value":"fixture"}}),
        ),
    ] {
        let res = http
            .post(format!("{base}/{resource}"))
            .bearer_auth(&pat)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
    }
    for (kind, pid) in [
        (SecretOwnerKind::Project, Some(project)),
        (SecretOwnerKind::User, None),
    ] {
        let skill = app
            .secret_skill_memory
            .create_or_update_skill(&ctx, org, kind, pid, md, md.into())
            .await
            .unwrap();
        let url = format!("{base}/skills/{}", skill.id);
        assert_eq!(
            http.get(&url)
                .bearer_auth(&guest_pat)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            http.get(&url)
                .bearer_auth(&pat)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let skills = http
        .get(format!("{base}/skills"))
        .bearer_auth(&guest_pat)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(skills["skills"], json!([]));
}

#[tokio::test]
async fn explicit_secret_scope_never_grants_an_organization_listing() {
    use cobordum_domain::rbac::{OrgRole, ProjectRole};
    let (addr, app) = spawn_server(true).await;
    let (admin, org, project, _) = owner(&app).await;
    let (member, _, _, token) = owner(&app).await;
    let user = member.principal_id;
    let email = app.auth_org.get_me(&member).await.unwrap().email;
    let invitation = app
        .auth_org
        .create_invitation(&admin, org, &email, OrgRole::Member)
        .await
        .unwrap();
    app.auth_org
        .respond_invitation(&member, invitation.id, true)
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let base = format!("http://{addr}/api/v1/orgs/{org}/secrets");
    let list = |query: &str| {
        client
            .get(format!("{base}?{query}"))
            .bearer_auth(&token)
            .send()
    };
    let new = |owner: Value| {
        client.post(&base).bearer_auth(&token).json(&json!({
        "name":"New", "owner":owner,"material":{"kind":"generic","value":"local-fixture-7287"}
    })).send()
    };
    let private = new(json!({"kind":"user"})).await.unwrap();
    assert_eq!(private.status(), 201);
    let private: Value = private.json().await.unwrap();
    assert_eq!(private["owner"]["user_id"], user.encode());
    assert!(!private.to_string().contains("local-fixture-7287"));
    let project_query = format!("owner_kind=project&owner_project_id={project}");
    for q in ["", "owner_kind=org", &project_query] {
        assert_eq!(list(q).await.unwrap().status(), 403);
    }
    let mine: Value = list("owner_kind=user").await.unwrap().json().await.unwrap();
    assert_eq!(mine["data"].as_array().unwrap().len(), 1);
    assert_eq!(mine["data"][0]["id"], private["id"]);
    app.auth_org
        .set_project_role(&admin, org, project, user, ProjectRole::Developer)
        .await
        .unwrap();
    let shared = new(json!({"kind":"project","project_id":project}))
        .await
        .unwrap();
    assert_eq!(shared.status(), 201);
    let shared: Value = shared.json().await.unwrap();
    let visible: Value = list(&project_query).await.unwrap().json().await.unwrap();
    assert_eq!(visible["data"].as_array().unwrap().len(), 1);
    assert_eq!(visible["data"][0]["id"], shared["id"]);
    assert_eq!(list("").await.unwrap().status(), 403);
    assert_eq!(list("owner_kind=org").await.unwrap().status(), 403);
    app.auth_org
        .remove_project_role(&admin, org, project, user)
        .await
        .unwrap();
    assert_eq!(list(&project_query).await.unwrap().status(), 403);
    let resp = client
        .get(format!("{}/{}", base, shared["id"].as_str().unwrap()))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn editing_metadata_cannot_renew_expired_project_material() {
    let (_, app) = spawn_server(true).await;
    let (ctx, org, project, _) = owner(&app).await;
    let service = &app.secret_skill_memory;
    let mut payload = BTreeMap::from([("access_token".to_owned(), "sample".to_owned())]);
    let past = app.deps.clock.now() - chrono::Duration::minutes(1);
    cobordum_domain::secret::set_access_token_expiry(&mut payload, past, 1).unwrap();
    let meta = service
        .create_secret(
            &ctx,
            org,
            "Local",
            SecretKind::OauthTokenSet,
            SecretOwnerKind::Project,
            Some(project),
            payload,
            json!({}),
        )
        .await
        .unwrap();
    service
        .patch_secret(
            &ctx,
            org,
            meta.id,
            Some("Edited"),
            Some(json!({"env":"test"})),
        )
        .await
        .unwrap();
    assert_eq!(
        service
            .decrypt_project_accessible_secret(org, project, meta.id)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let fresh = BTreeMap::from([("access_token".to_owned(), "updated".to_owned())]);
    let next = service
        .add_secret_version(&ctx, org, meta.id, fresh)
        .await
        .unwrap();
    assert_eq!(next.current_version_number, 2);
    assert!(
        service
            .decrypt_project_accessible_secret(org, project, meta.id)
            .await
            .is_ok()
    );
}
