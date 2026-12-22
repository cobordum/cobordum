//! Daemon HTTP transport and wire views. Session transitions use the same
//! transactional service as heartbeat and disconnect handling on WebSocket.
use super::*;
use cobordum_domain::machine::{DAEMON_HEARTBEAT_MS, DAEMON_LEASE_SECONDS};
use serde_json::{Value, json};

pub(super) async fn daemon_bootstrap(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
) -> ApiResult<Json<Value>> {
    let (org_id, inst_id) = app.platform.bootstrap_daemon(&ctx).await?;
    let machine_id_s = ctx.principal_id.encode();
    let _ = app
        .audit
        .record(
            Some(org_id),
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.bootstrapped",
            Some(inst_id.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            json!({"machine_id": machine_id_s}),
        )
        .await;

    let ws_base = app
        .deps
        .config
        .public_api_url
        .trim_end_matches('/')
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);

    Ok(Json(json!({
        "installation_id": inst_id.encode(),
        "machine_id": machine_id_s,
        "pqc_public_keys": get_pqc_public_keys(State(app)).await.0,
        "heartbeat_interval_seconds": DAEMON_HEARTBEAT_MS / 1000,
        "ws_url_template": format!("{ws_base}/daemon/runtimes/{{runtime_id}}/socket"),
    })))
}

#[derive(Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct FailureQuery {
    stage: Option<String>,
    exit_status: Option<u8>,
    capture_status: Option<u8>,
    daemon_version: Option<String>,
    target_version: Option<String>,
}

pub(super) fn failure_stage(s: &str) -> bool {
    matches!(
        s,
        "startup_script"
            | "daemon_install"
            | "daemon_update"
            | "daemon_runtime"
            | "daemon_uninstall"
            | "daemon_uninstalled"
    )
}

#[derive(Deserialize)]
struct DaemonFailureReq {
    runtime_id: Option<String>,
    machine_id: Option<String>,
    code: String,
    message: String,
    #[serde(default)]
    details: Value,
}

fn failure_request(
    query: FailureQuery,
    headers: &HeaderMap,
    body: &[u8],
) -> DomainResult<DaemonFailureReq> {
    // Older daemons sent a JSON failure envelope without query parameters.
    if query == FailureQuery::default()
        && !body.is_empty()
        && has_media_type(headers, "application/json")
    {
        let legacy: DaemonFailureReq = serde_json::from_slice(body)
            .map_err(|_| DomainError::validation("invalid JSON failure report"))?;
        if legacy.code.trim().is_empty() || legacy.message.trim().is_empty() {
            return Err(DomainError::validation(
                "failure code and message are required",
            ));
        }
        return Ok(legacy);
    }
    let stage = query
        .stage
        .filter(|stage| failure_stage(stage))
        .ok_or_else(|| DomainError::validation("a valid failure stage is required"))?;
    if query.exit_status == Some(0)
        || [query.daemon_version.as_ref(), query.target_version.as_ref()]
            .into_iter()
            .flatten()
            .any(|v| v.chars().count() > 100)
    {
        return Err(DomainError::validation(
            "invalid exit status or version length",
        ));
    }
    if !body.is_empty() && !has_media_type(headers, "text/plain") {
        return Err(DomainError::new(
            ErrorCode::UnsupportedMediaType,
            "expected text/plain",
        ));
    }
    let text =
        std::str::from_utf8(body).map_err(|_| DomainError::validation("expected UTF-8 output"))?;
    // The protocol sends at most one extra character to signal truncation.
    let count = text.chars().take(4098).count();
    if count > 4097 {
        return Err(DomainError::validation(
            "failure output exceeds 4097 characters",
        ));
    }
    let tail = if count == 4097 {
        &text[text.chars().next().map_or(0, char::len_utf8)..]
    } else {
        text
    };
    let mut details = json!({
        "output_tail": tail,
        "output_truncated": count > 4096 || query.capture_status.unwrap_or_default() != 0,
    });
    if matches!(stage.as_str(), "startup_script" | "daemon_install") {
        details["exit_status"] = json!(query.exit_status);
    }
    if stage == "daemon_update" {
        details["daemon_version"] = json!(query.daemon_version);
        details["target_version"] = json!(query.target_version);
    }
    Ok(DaemonFailureReq {
        runtime_id: None,
        machine_id: None,
        code: stage,
        message: String::new(),
        details,
    })
}

pub(super) async fn daemon_report_failure(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Query(query): Query<FailureQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    ctx.require_machine_daemon()?;
    let req = failure_request(query, &headers, &body)?;
    let caller_machine_s = ctx.principal_id.encode();
    if let Some(ref mid) = req.machine_id
        && mid != &caller_machine_s
    {
        return Err(ApiError(DomainError::forbidden(
            "cannot report failure for another machine",
        )));
    }
    if let Some(ref rt_id) = req.runtime_id {
        let _ = get_scoped_resource(
            &app,
            KIND_DAEMON_RUNTIME,
            rt_id,
            None,
            None,
            Some(&caller_machine_s),
            "daemon runtime not found",
        )
        .await?;
    }
    let machine_org = app
        .deps
        .resources
        .get(KIND_MACHINE, &caller_machine_s)
        .await?
        .and_then(|m| m.org_id);
    let org_id = machine_org
        .as_deref()
        .and_then(|s| PublicId::parse(IdKind::Organization, s).ok());

    // The machine owns one diagnostic slot. Keep report contents out of the audit log.
    let failure_id = caller_machine_s.clone();
    let now = app.deps.clock.now();
    app.deps
        .resources
        .upsert(StoredResource {
            id: failure_id.clone(),
            org_id: machine_org,
            project_id: None,
            parent_id: Some(caller_machine_s.clone()),
            kind: KIND_DAEMON_FAILURE.to_owned(),
            name: Some(req.code.trim().to_owned()),
            state: Some("recorded".to_owned()),
            payload: json!({
                "id": failure_id,
                "machine_id": caller_machine_s,
                "runtime_id": req.runtime_id,
                "code": req.code.trim(),
                "message": req.message.trim(),
                "details": req.details,
                "recorded_at": now.to_rfc3339(),
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
        .await?;

    let _ = app
        .audit
        .record(
            org_id,
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.failure_reported",
            Some(failure_id),
            AuditOutcome::Failed,
            Some("api"),
            json!({
                "runtime_id": req.runtime_id,
                "code": req.code.trim(),
            }),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

fn runtime_view(session: &StoredResource) -> Value {
    let details = &session.payload;
    let last_seen = details["last_heartbeat_at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map_or(session.created_at, |d| d.to_utc());
    let active = session.state.as_deref() == Some("online");
    json!({
        "id": session.id, "org_id": session.org_id, "machine_id": details["machine_id"],
        "daemon_instance_id": details["daemon_instance_id"],
        "daemon_version": details["daemon_version"].as_str().unwrap_or_default(),
        "state": if active { "active" } else { "ended" },
        "state_reason_code": details["end_reason"].as_str().unwrap_or_default(),
        "state_reason_message": "",
        "created_at": session.created_at, "last_seen_at": last_seen,
        "lease_expires_at": last_seen + chrono::Duration::seconds(DAEMON_LEASE_SECONDS),
        "next_heartbeat_after_ms": DAEMON_HEARTBEAT_MS,
        "ended_at": details["ended_at"],
        "capacity": details.get("capacity").cloned().unwrap_or_else(|| json!({})),
    })
}

pub(super) async fn daemon_register_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    DaemonTokenId(token_id): DaemonTokenId,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (_, session) = app
        .platform
        .register_daemon_session(&ctx, &token_id, body)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "runtime": runtime_view(&session),
            "reconciliation": {"processes": []},
        })),
    ))
}

pub(super) async fn daemon_end_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    DaemonTokenId(token_id): DaemonTokenId,
    Path(rt_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let rt = PublicId::parse(IdKind::DaemonRuntime, &rt_id)?;
    app.platform.daemon_session(&ctx, rt, &token_id).await?;
    let session = app
        .platform
        .update_daemon_runtime(&ctx, rt, DaemonUpdate::End("graceful_end"))
        .await?;
    global_daemon_ws_hub().unregister(rt, ctx.principal_id);
    Ok(Json(runtime_view(&session)))
}

pub(super) async fn daemon_sleep_runtime(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    DaemonTokenId(token_id): DaemonTokenId,
    Path(rt_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let rt = PublicId::parse(IdKind::DaemonRuntime, &rt_id)?;
    app.platform.daemon_session(&ctx, rt, &token_id).await?;
    let session = app
        .platform
        .update_daemon_runtime(&ctx, rt, DaemonUpdate::Sleep)
        .await?;
    global_daemon_ws_hub().unregister(rt, ctx.principal_id);
    let _ = app
        .audit
        .record(
            session
                .org_id
                .as_deref()
                .and_then(|id| PublicId::parse(IdKind::Organization, id).ok()),
            None,
            Some(ctx.principal_id),
            AuditCategory::MachineDaemon,
            "daemon.runtime_slept",
            Some(rt.encode()),
            AuditOutcome::Succeeded,
            Some("api"),
            json!({"machine_id": ctx.principal_id}),
        )
        .await;
    Ok(Json(runtime_view(&session)))
}

pub(super) async fn daemon_git_credentials(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.require_machine_daemon()?;
    let pid = PublicId::parse(IdKind::Process, &proc_id)?;
    let proc = daemon_owned_process(&app, ctx.principal_id, pid).await?;
    let agent = app.agent_runtime.get_agent_internal(proc.agent_id).await?;
    if agent.org_id != proc.org_id || agent.project_id != proc.project_id || !proc.state.is_live() {
        return Err(ApiError(DomainError::forbidden(
            "process is not active in this agent scope",
        )));
    }
    let cfg = app
        .agent_runtime
        .get_agent_config(agent.current_config_id)
        .await?;
    if cfg.compiled.definition.git_credentials.is_none() {
        return Err(DomainError::forbidden("agent config does not grant git credentials").into());
    }
    // A stored integration credential has neither a per-process grant nor
    // repository-scoped expiry. Never substitute it for an installation token.
    Err(DomainError::new(
        ErrorCode::ServiceUnavailable,
        "short-lived process-scoped Git credentials are unavailable",
    )
    .into())
}

#[derive(Deserialize, Default)]
pub(super) struct SkillArchiveQuery {
    #[serde(alias = "download_token")]
    token: Option<String>,
    expires_at: Option<i64>,
    revision_id: Option<String>,
}

pub(super) async fn daemon_skill_archive(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(skill_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<SkillArchiveQuery>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let token = headers
        .get("x-skill-download-token")
        .and_then(|v| v.to_str().ok())
        .or(q.token.as_deref())
        .ok_or_else(|| DomainError::unauthorized("missing skill download token"))?;
    let (token, expiry) = match token.split_once(':') {
        Some((token, expires)) => (token, expires.parse::<i64>().ok()),
        None => (token, q.expires_at),
    };
    let expires = expiry
        .ok_or_else(|| DomainError::unauthorized("missing or invalid skill download expiry"))?;
    let sid = PublicId::parse(IdKind::Skill, &skill_id)?;
    let machine = app
        .deps
        .resources
        .get(KIND_MACHINE, &ctx.principal_id.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    let org = machine
        .org_id
        .as_deref()
        .ok_or_else(|| DomainError::forbidden("machine has no organization"))?;
    let rec = get_scoped_resource(
        &app,
        KIND_SKILL,
        &sid.encode(),
        Some(org),
        None,
        None,
        "skill not found",
    )
    .await?;
    let skill: Skill =
        serde_json::from_value(rec.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if skill.id != sid || skill.org_id.encode() != org || skill.owner_kind == SecretOwnerKind::User
    {
        return Err(ApiError(DomainError::not_found("skill not found")));
    }
    let rev_id = q
        .revision_id
        .as_deref()
        .map(|id| PublicId::parse(IdKind::SkillRevision, id))
        .transpose()?
        .unwrap_or(skill.current_revision_id);
    app.secret_skill_memory.verify_skill_download_token(
        sid,
        rev_id,
        ctx.principal_id,
        token,
        expires,
    )?;
    let blob_key = format!("skills/{sid}/{rev_id}");
    let (bytes, digest) = app
        .deps
        .blobs
        .get_blob(&blob_key)
        .await?
        .ok_or_else(|| DomainError::not_found("skill archive blob not found"))?;
    Ok((
        download_headers("x-cobordum-archive-digest", &digest)?,
        bytes,
    ))
}

pub(super) fn download_headers(name: &'static str, digest: &str) -> DomainResult<HeaderMap> {
    let invalid = |_| DomainError::internal("invalid stored digest");
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(name, HeaderValue::from_str(digest).map_err(invalid)?);
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{digest}\"")).map_err(invalid)?,
    );
    Ok(headers)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DaemonUploadQuery {
    filename: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DaemonDownloadQuery {
    artifact_id: Option<String>,
}

async fn daemon_owned_process(
    app: &Application,
    machine_id: PublicId,
    pid: PublicId,
) -> DomainResult<ProcessRecord> {
    let row = app
        .deps
        .resources
        .get(KIND_PROCESS, &pid.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("process not found"))?;
    let proc: ProcessRecord =
        serde_json::from_value(row.payload).map_err(|e| DomainError::internal(e.to_string()))?;
    if proc.machine_id != machine_id {
        return Err(DomainError::forbidden("process belongs to another machine"));
    }
    let machine = app
        .deps
        .resources
        .get(KIND_MACHINE, &machine_id.encode())
        .await?
        .ok_or_else(|| DomainError::not_found("machine not found"))?;
    if proc.id != pid
        || row.org_id.as_ref() != Some(&proc.org_id.encode())
        || row.project_id.as_ref() != Some(&proc.project_id.encode())
        || machine.org_id != row.org_id
        || machine
            .project_id
            .as_ref()
            .is_some_and(|p| Some(p) != row.project_id.as_ref())
    {
        return Err(DomainError::not_found("process not found"));
    }
    Ok(proc)
}

pub(super) async fn daemon_upload_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<DaemonUploadQuery>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    ctx.require_machine_daemon()?;
    let pid = PublicId::parse(IdKind::Process, &proc_id)?;
    let proc = daemon_owned_process(&app, ctx.principal_id, pid).await?;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("application/octet-stream");
    let filename = q
        .filename
        .or_else(|| {
            headers
                .get("x-cobordum-filename")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| DomainError::validation("artifact filename is required"))?;
    let art = app
        .agent_runtime
        .store_process_artifact(&proc, content_type, filename, body)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "artifact_id": art.id.encode(),
            "path": format!("/artifacts/{}", art.id.encode()),
            "digest": art.digest,
            "size_bytes": art.size_bytes,
        })),
    ))
}

pub(super) async fn daemon_download_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(proc_id): Path<String>,
    Query(q): Query<DaemonDownloadQuery>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_machine_daemon()?;
    let pid = PublicId::parse(IdKind::Process, &proc_id)?;
    let proc = daemon_owned_process(&app, ctx.principal_id, pid).await?;
    let art_id = if let Some(ref aid_s) = q.artifact_id {
        PublicId::parse(IdKind::Artifact, aid_s)?
    } else {
        let map_rec = get_scoped_resource(
            &app,
            KIND_DAEMON_PROCESS_ARTIFACT,
            &pid.encode(),
            Some(&proc.org_id.encode()),
            Some(&proc.project_id.encode()),
            Some(&proc.machine_id.encode()),
            "file not found",
        )
        .await?;
        let aid_s = map_rec
            .payload
            .get("artifact_id")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::not_found("file not found"))?;
        PublicId::parse(IdKind::Artifact, aid_s)?
    };
    let art = app
        .agent_runtime
        .get_artifact(proc.org_id, proc.project_id, proc.agent_id, art_id)
        .await?;
    let bytes = app.agent_runtime.artifact_content(&art).await?;
    if bytes.len() > DAEMON_MAX_FILE_DOWNLOAD_BYTES {
        return Err(ApiError(DomainError::new(
            ErrorCode::RequestTooLarge,
            "daemon file download exceeds 48 MiB",
        )));
    }
    Ok((
        download_headers("x-cobordum-file-digest", &art.digest)?,
        bytes,
    ))
}
