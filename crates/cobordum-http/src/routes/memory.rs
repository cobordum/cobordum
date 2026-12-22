//! Directory pages contain immediate children. Mutations use the project
//! transaction that validates both the caller and the digest precondition.
use super::*;
use cobordum_app::secret_skill_memory_service::MemoryStorePatch;
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::memory::{MemoryDirectoryEntry, memory_directory, validate_memory_path};
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateMemoryStoreReq {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_mem_access")]
    agent_access: MemoryStoreAccess,
}

fn default_mem_access() -> MemoryStoreAccess {
    MemoryStoreAccess::ReadWrite
}

fn store_ids((o, p, s): (String, String, String)) -> DomainResult<(PublicId, PublicId, PublicId)> {
    let (org, project) = scope(&(o, p))?;
    Ok((org, project, PublicId::parse(IdKind::MemoryStore, &s)?))
}

async fn stores(
    app: &Application,
    ctx: &AuthContext,
    org: PublicId,
    project: Option<PublicId>,
    page: Page,
) -> ApiResult<Json<Value>> {
    page.validate_name()?;
    let mut stores = app
        .secret_skill_memory
        .list_memory_stores(ctx, org, project)
        .await?;
    stores.retain(|store| page.matches_name(&store.name));
    let (data, next) = page.take(
        &json!(["memory_stores", org, project]).to_string(),
        stores,
        |store| (store.name.clone(), store.id.encode()),
        false,
    )?;
    Ok(list_response(
        "memory_stores",
        data.iter().map(|s| json!(s)).collect(),
        next,
    ))
}

pub(super) async fn list_org_memory_stores(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    stores(
        &app,
        &ctx,
        PublicId::parse(IdKind::Organization, &org)?,
        None,
        page,
    )
    .await
}

pub(super) async fn list_project_memory_stores(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let (org, project) = scope(&ids)?;
    stores(&app, &ctx, org, Some(project), page).await
}

pub(super) async fn create_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String)>,
    Json(req): Json<CreateMemoryStoreReq>,
) -> ApiResult<impl IntoResponse> {
    let (org, project) = scope(&ids)?;
    let store = app
        .secret_skill_memory
        .create_memory_store(
            &ctx,
            org,
            project,
            &req.name,
            &req.description,
            req.agent_access,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        with_alias("memory_store", json!(store)),
    ))
}

pub(super) async fn get_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = store_ids(ids)?;
    let store = app
        .secret_skill_memory
        .get_memory_store(&ctx, org, project, id)
        .await?;
    Ok(with_alias("memory_store", json!(store)))
}

pub(super) async fn patch_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    Json(patch): Json<MemoryStorePatch>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = store_ids(ids)?;
    let store = app
        .secret_skill_memory
        .patch_memory_store(&ctx, org, project, id, patch)
        .await?;
    Ok(with_alias("memory_store", json!(store)))
}

pub(super) async fn delete_memory_store(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, project, id) = store_ids(ids)?;
    app.secret_skill_memory
        .delete_memory_store(&ctx, org, project, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct MemoryDirectoryQuery {
    path: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct MemoryFileQuery {
    path: String,
    expected_digest: Option<String>,
}

pub(super) async fn list_memory_files(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    Query(q): Query<MemoryDirectoryQuery>,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = store_ids(ids)?;
    let service = &app.secret_skill_memory;
    service.get_memory_store(&ctx, org, project, id).await?;
    let prefix = match q.path.as_deref() {
        None | Some("" | "/") => String::new(),
        Some(raw) => {
            let path = validate_memory_path(raw.strip_suffix('/').unwrap_or(raw))?;
            format!("{path}/")
        }
    };
    let mut files = service.list_memory_files(id, Some(&prefix)).await?;
    if files.is_empty() && !prefix.is_empty() {
        return Err(DomainError::new(ErrorCode::PathNotFound, "memory directory not found").into());
    }
    let entries = memory_directory(&files, &prefix);
    let paginate = q.limit.is_some() || q.cursor.is_some();
    let page = Page::from_query(q.limit, q.cursor);
    let (data, next) = page.take(
        &json!(["memory_files", org, project, id, prefix]).to_string(),
        entries,
        |e| {
            let path = match e {
                MemoryDirectoryEntry::File { path, .. }
                | MemoryDirectoryEntry::Directory { path, .. } => path,
            };
            // One component is at most 255 bytes, even in deeply nested stores.
            path.strip_prefix(&prefix).unwrap_or(path).to_owned()
        },
        false,
    )?;
    // Older clients read a recursive listing without pagination. Explicitly
    // paged requests include only the regular files on that page.
    if paginate {
        let direct: std::collections::BTreeSet<_> = data
            .iter()
            .filter_map(|entry| match entry {
                MemoryDirectoryEntry::File { path, .. } => Some(path.as_str()),
                MemoryDirectoryEntry::Directory { .. } => None,
            })
            .collect();
        files.retain(|file| direct.contains(file.path.as_str()));
    }
    Ok(Json(json!({"data":data,"files":files,"next_cursor":next})))
}

pub(super) async fn download_memory_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
) -> ApiResult<impl IntoResponse> {
    let (org, project, id) = store_ids(ids)?;
    let service = &app.secret_skill_memory;
    service.get_memory_store(&ctx, org, project, id).await?;
    let (bytes, digest) = service.read_memory_file(id, &q.path).await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let invalid = |_| DomainError::internal("invalid stored content digest");
    headers.insert(
        "x-cobordum-file-digest",
        HeaderValue::from_str(&digest).map_err(invalid)?,
    );
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{digest}\"")).map_err(invalid)?,
    );
    Ok((StatusCode::OK, headers, bytes))
}

pub(super) async fn write_memory_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let (org, project, id) = store_ids(ids)?;
    let (path, digest) = app
        .secret_skill_memory
        .write_project_file(
            &ctx,
            org,
            project,
            id,
            &q.path,
            body,
            q.expected_digest.as_deref(),
        )
        .await?;
    Ok(Json(json!({"path": path, "digest":digest})))
}

pub(super) async fn delete_memory_file(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(ids): Path<(String, String, String)>,
    Query(q): Query<MemoryFileQuery>,
) -> ApiResult<StatusCode> {
    let (org, project, id) = store_ids(ids)?;
    app.secret_skill_memory
        .delete_project_file(
            &ctx,
            org,
            project,
            id,
            &q.path,
            q.expected_digest.as_deref(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
