//! Exercise the public multipart contract against the real HTTP and storage adapters.
use super::*;
use cobordum_domain::memory::content_digest;
use cobordum_domain::skill::MAX_SKILL_MD_BYTES;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use reqwest::multipart::{Form, Part};
use serde_json::{Value, json};
use std::io::Read;

const MD: &str = "---\nname: build-helper\ndescription: first\n---\n# Help\n";
const EDIT: &str = "---\nname: build-helper\ndescription: second\n---\n# Guía\n";
const BINARY: &[u8] = &[0, 0xff, 0x7f, 0, 10, 0x82];

fn package(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for &(path, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(data.len() as u64);
        tar.append_data(&mut header, path, data).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn upload(bytes: Vec<u8>) -> Form {
    Form::new().part("archive", Part::bytes(bytes).file_name("skill.tar.gz"))
}

fn owned(form: Form, owner: Value) -> Form {
    form.part(
        "owner",
        Part::text(owner.to_string())
            .mime_str("application/json")
            .unwrap(),
    )
}

async fn checked(response: reqwest::Response, status: u16) -> Value {
    let code = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(code, status, "{body}");
    serde_json::from_str(&body).unwrap()
}

async fn blob(app: &Application, skill: &Value) -> Vec<u8> {
    let key = format!(
        "skills/{}/{}",
        skill["id"].as_str().unwrap(),
        skill["revision_id"].as_str().unwrap()
    );
    let (bytes, digest) = app.deps.blobs.get_blob(&key).await.unwrap().unwrap();
    assert_eq!(digest, content_digest(&bytes));
    assert_eq!(skill["skill"]["archive_digest"], digest);
    bytes.to_vec()
}

fn assert_package(archive: &[u8], markdown: &str, data: &[u8]) {
    let mut tar = tar::Archive::new(GzDecoder::new(archive));
    let mut files = std::collections::BTreeMap::new();
    for entry in tar.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        assert_eq!(entry.header().mode().unwrap(), 0o755);
        let mut bytes = vec![];
        entry.read_to_end(&mut bytes).unwrap();
        assert!(files.insert(path, bytes).is_none());
    }
    assert_eq!(files.len(), 2);
    assert_eq!(files["helper/SKILL.md"], markdown.as_bytes());
    assert_eq!(files["helper/bin/tool"], data);
}

async fn daemon_downloads(
    app: &Application,
    addr: SocketAddr,
    pat: &str,
    org: &str,
    versions: &[&Value],
) {
    let client = reqwest::Client::new();
    let machine = checked(
        client
            .post(format!("http://{addr}/api/v1/orgs/{org}/machines"))
            .bearer_auth(pat)
            .json(&json!({"name":"archive-reader"}))
            .send()
            .await
            .unwrap(),
        201,
    )
    .await;
    let mid = PublicId::parse(IdKind::Machine, machine["machine"]["id"].as_str().unwrap()).unwrap();
    let token = machine["daemon_token"].as_str().unwrap();
    for version in versions {
        let sid = PublicId::parse(IdKind::Skill, version["id"].as_str().unwrap()).unwrap();
        let rev = PublicId::parse(
            IdKind::SkillRevision,
            version["revision_id"].as_str().unwrap(),
        )
        .unwrap();
        let (signature, expiry) = app
            .secret_skill_memory
            .sign_skill_download_token(sid, rev, mid)
            .unwrap();
        let res = client
            .get(format!("http://{addr}/api/v1/daemon/skills/{sid}/archive"))
            .bearer_auth(token)
            .header("X-Skill-Download-Token", signature)
            .query(&[
                ("revision_id", rev.encode()),
                ("expires_at", expiry.to_string()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.headers()["x-cobordum-archive-digest"],
            version["skill"]["archive_digest"].as_str().unwrap()
        );
        assert_eq!(res.bytes().await.unwrap(), blob(app, version).await);
    }
}

#[tokio::test]
async fn multipart_preserves_binary_files_across_edits_and_revisions() {
    let (addr, app) = spawn_server(true).await;
    let (_, pat, org, project, _) = setup_user_org_project(&app, "skill-files@example.org").await;
    let base = format!("http://{addr}/api/v1/orgs/{org}/skills");
    let client = reqwest::Client::new();
    let owner = json!({"kind":"project","project_id":project});
    let source = package(&[
        ("helper/bin/tool", BINARY),
        ("helper/SKILL.md", MD.as_bytes()),
    ]);
    let create = || {
        client
            .post(&base)
            .bearer_auth(&pat)
            .multipart(owned(upload(source.clone()), owner.clone()))
            .send()
    };
    let v1 = checked(create().await.unwrap(), 201).await;
    assert_eq!(v1["owner"], owner);
    assert_eq!(v1["revision"], 1);
    assert_eq!(v1["name"], "build-helper");
    assert_eq!(v1["skill_md"], MD);
    assert_eq!(v1["id"], v1["skill"]["id"]);
    assert_eq!(v1["revision_id"], v1["skill"]["current_revision_id"]);
    assert_eq!(
        v1["files"],
        json!([{"path":"SKILL.md", "size":MD.len()}, {"path":"bin/tool","size":BINARY.len()}])
    );
    assert_eq!(v1["skill"]["files"], json!(["SKILL.md", "bin/tool"]));
    let url = format!("{base}/{}", v1["id"].as_str().unwrap());
    let get = || client.get(&url).bearer_auth(&pat).send();
    let post = |form| client.post(&url).bearer_auth(&pat).multipart(form).send();
    assert_eq!(checked(get().await.unwrap(), 200).await, v1);
    let v2 = checked(post(Form::new().text("skill_md", EDIT)).await.unwrap(), 200).await;
    assert_eq!(v2["id"], v1["id"]);
    assert_eq!(v2["revision"], 2);
    assert_eq!(v2["description"], "second");
    assert_eq!(v2["files"][0]["size"], EDIT.len());
    assert_ne!(v2["revision_id"], v1["revision_id"]);
    assert_eq!(v2["created_at"], v1["created_at"]);
    assert_eq!(checked(get().await.unwrap(), 200).await, v2);
    let v3 = checked(
        client
            .post(&url)
            .bearer_auth(&pat)
            .json(&json!({"skill_md":MD}))
            .send()
            .await
            .unwrap(),
        200,
    )
    .await;
    assert_eq!(v3["revision"], 3);
    let replacement = package(&[("SKILL.md", EDIT.as_bytes()), ("notes", b"v4")]);
    let v4 = checked(post(upload(replacement.clone())).await.unwrap(), 200).await;
    assert_eq!(v4["revision"], 4);
    assert_eq!(v4["files"][1], json!({"path":"notes","size":2}));
    let v5 = checked(create().await.unwrap(), 201).await;
    assert_eq!(v5["id"], v1["id"]);
    assert_eq!(v5["revision"], 5);
    assert_eq!(blob(&app, &v1).await, source);
    assert_package(&blob(&app, &v2).await, EDIT, BINARY);
    assert_package(&blob(&app, &v3).await, MD, BINARY);
    assert_eq!(blob(&app, &v4).await, replacement);
    assert_eq!(blob(&app, &v5).await, source);
    daemon_downloads(&app, addr, &pat, &org, &[&v1, &v2, &v4]).await;
    assert_eq!(
        client
            .delete(&url)
            .bearer_auth(&pat)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(get().await.unwrap().status(), 404);
    for value in [v1, v2, v3, v4, v5] {
        let key = format!(
            "skills/{}/{}",
            value["id"].as_str().unwrap(),
            value["revision_id"].as_str().unwrap()
        );
        assert!(app.deps.blobs.get_blob(&key).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn invalid_skill_parts_and_archives_leave_the_head_unchanged() {
    let (addr, app) = spawn_server(true).await;
    let (_, pat, org, _, _) = setup_user_org_project(&app, "skill-errors@example.org").await;
    let base = format!("http://{addr}/api/v1/orgs/{org}/skills");
    let client = reqwest::Client::new();
    let source = package(&[("SKILL.md", MD.as_bytes())]);
    let owner = json!({"kind":"org"});
    let create = |form| client.post(&base).bearer_auth(&pat).multipart(form).send();
    for form in [
        upload(source.clone()),
        owned(Form::new(), owner.clone()),
        owned(upload(source.clone()), json!({"kind":"project"})),
        owned(
            upload(source.clone()),
            json!({"kind":"user","project_id":"unexpected"}),
        ),
        owned(upload(source.clone()), owner.clone()).text("unknown", "extra"),
        owned(upload(source.clone()), owner.clone()).text("owner", owner.to_string()),
    ] {
        checked(create(form).await.unwrap(), 400).await;
    }
    let v1 = checked(
        create(owned(upload(source.clone()), owner)).await.unwrap(),
        201,
    )
    .await;
    assert_eq!(v1["revision"], 1);
    let url = format!("{base}/{}", v1["id"].as_str().unwrap());
    let post = |form| client.post(&url).bearer_auth(&pat).multipart(form).send();
    for form in [
        Form::new(),
        upload(source.clone()).text("skill_md", MD),
        owned(upload(source.clone()), json!({"kind":"org"})),
        Form::new().text("skill_md", MD).text("skill_md", EDIT),
        Form::new().part("skill_md", Part::bytes(vec![0xff])),
        Form::new().text("skill_md", "---\nname: rename\n---"),
        upload(package(&[("SKILL.md", b"---\nname: rename\n---")])),
        upload(package(&[("SKILL.md", b"no frontmatter")])),
        upload(package(&[("SKILL.md", b"\xff")])),
        upload(package(&[
            ("SKILL.md", MD.as_bytes()),
            ("SKILL.md", MD.as_bytes()),
        ])),
        upload(package(&[("extra", BINARY)])),
        upload(package(&[
            ("top/SKILL.md", MD.as_bytes()),
            ("other/file", BINARY),
        ])),
        upload(source[..source.len() - 2].to_vec()),
        upload(b"not an archive".to_vec()),
    ] {
        checked(post(form).await.unwrap(), 400).await;
    }
    let large = "x".repeat(MAX_SKILL_MD_BYTES + 1);
    for form in [
        Form::new().text("skill_md", large.clone()),
        upload(package(&[("SKILL.md", large.as_bytes())])),
    ] {
        checked(post(form).await.unwrap(), 413).await;
    }
    assert_eq!(
        checked(
            client.get(&url).bearer_auth(&pat).send().await.unwrap(),
            200
        )
        .await,
        v1
    );
}

#[tokio::test]
async fn concurrent_markdown_edit_uses_its_committed_predecessor() {
    let (addr, app) = spawn_server(true).await;
    let (_, pat, org, _, _) = setup_user_org_project(&app, "skill-race@example.org").await;
    let base = format!("http://{addr}/api/v1/orgs/{org}/skills");
    let client = reqwest::Client::new();
    let pack = |data: &[u8]| {
        package(&[
            ("helper/SKILL.md", MD.as_bytes()),
            ("helper/bin/tool", data),
        ])
    };
    let first = pack(b"before");
    let second = pack(b"after");
    let v1 = checked(
        client
            .post(&base)
            .bearer_auth(&pat)
            .multipart(owned(upload(first.clone()), json!({"kind":"org"})))
            .send()
            .await
            .unwrap(),
        201,
    )
    .await;
    let url = format!("{base}/{}", v1["id"].as_str().unwrap());
    let post = |form| client.post(&url).bearer_auth(&pat).multipart(form).send();
    let (archive, edit) = tokio::join!(
        post(upload(second.clone())),
        post(Form::new().text("skill_md", EDIT))
    );
    let archive = checked(archive.unwrap(), 200).await;
    let edit = checked(edit.unwrap(), 200).await;
    let (head, expected): (&Value, &[u8]) =
        match (archive["revision"].as_u64(), edit["revision"].as_u64()) {
            (Some(2), Some(3)) => (&edit, b"after"),
            (Some(3), Some(2)) => (&archive, b"before"),
            other => panic!("updates did not serialize as revisions 2 and 3: {other:?}"),
        };
    assert_eq!(
        &checked(
            client.get(&url).bearer_auth(&pat).send().await.unwrap(),
            200
        )
        .await,
        head
    );
    assert_package(&blob(&app, &edit).await, EDIT, expected);
    assert_eq!(blob(&app, &archive).await, second);
    assert_eq!(blob(&app, &v1).await, first);
}

#[tokio::test]
async fn existing_path_only_rows_and_raw_markdown_remain_readable() {
    let (addr, app) = spawn_server(true).await;
    let (uid, pat, org, _, _) = setup_user_org_project(&app, "old-skill@example.org").await;
    let base = format!("http://{addr}/api/v1/orgs/{org}/skills");
    let client = reqwest::Client::new();
    let v1 = checked(
        client
            .post(&base)
            .bearer_auth(&pat)
            .json(&json!({"skill_md":MD, "owner_kind":"user"}))
            .send()
            .await
            .unwrap(),
        201,
    )
    .await;
    assert_eq!(v1["owner"], json!({"kind":"user","user_id":uid}));
    let id = v1["id"].as_str().unwrap();
    let url = format!("{base}/{id}");
    let mut row = app.deps.resources.get("skill", id).await.unwrap().unwrap();
    row.payload["files"] = json!(["SKILL.md"]);
    app.deps.resources.upsert(row).await.unwrap();
    let get = || client.get(&url).bearer_auth(&pat).send();
    assert_eq!(checked(get().await.unwrap(), 200).await, v1);
    let edit = || {
        client
            .post(&url)
            .bearer_auth(&pat)
            .json(&json!({"skill_md":EDIT}))
            .send()
    };
    let v2 = checked(edit().await.unwrap(), 200).await;
    assert_eq!(v2["owner"], v1["owner"]);
    assert_eq!(v2["revision"], 2);
    assert_eq!(blob(&app, &v1).await, MD.as_bytes());
    assert_eq!(blob(&app, &v2).await, EDIT.as_bytes());

    // A missing archive is not permission to silently turn a package
    // into an unrelated, standalone Markdown revision.
    let key = format!("skills/{id}/{}", v2["revision_id"].as_str().unwrap());
    app.deps.blobs.delete_blob(&key).await.unwrap();
    checked(edit().await.unwrap(), 409).await;
    assert_eq!(checked(get().await.unwrap(), 200).await, v2);
}

#[tokio::test]
async fn both_upload_routes_accept_packages_above_axums_default_limit() {
    let (addr, app) = spawn_server(true).await;
    let (_, pat, org, _, _) = setup_user_org_project(&app, "big-skill@example.org").await;
    let base = format!("http://{addr}/api/v1/orgs/{org}/skills");
    let client = reqwest::Client::new();
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::none()));
    let mut header = tar::Header::new_gnu();
    header.set_size(MD.len() as u64);
    tar.append_data(&mut header, "SKILL.md", MD.as_bytes())
        .unwrap();
    let size = 2 * 1024 * 1024;
    header.set_size(size);
    tar.append_data(&mut header, "assets/large", std::io::repeat(7).take(size))
        .unwrap();
    let large = tar.into_inner().unwrap().finish().unwrap();
    assert!(large.len() > size as usize);
    let v1 = checked(
        client
            .post(&base)
            .bearer_auth(&pat)
            .multipart(owned(upload(large.clone()), json!({"kind":"org"})))
            .send()
            .await
            .unwrap(),
        201,
    )
    .await;
    let url = format!("{base}/{}", v1["id"].as_str().unwrap());
    let v2 = checked(
        client
            .post(&url)
            .bearer_auth(&pat)
            .multipart(upload(large.clone()))
            .send()
            .await
            .unwrap(),
        200,
    )
    .await;
    assert_eq!(v2["revision"], 2);
    assert_eq!(v2["files"][1]["size"], size);
    assert_eq!(blob(&app, &v2).await, large);
}
