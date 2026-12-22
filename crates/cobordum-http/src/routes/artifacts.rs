use super::*;
use cobordum_app::agent_runtime_service::ArtifactRecord;

async fn metadata(
    app: &Application,
    ctx: &AuthContext,
    (o, p, a, art): (String, String, String, String),
) -> DomainResult<ArtifactRecord> {
    let (org, project, agent) = agent_path((o, p, a))?;
    let id = PublicId::parse(IdKind::Artifact, &art)?;
    app.agent_runtime
        .get_agent(ctx, org, project, agent)
        .await?;
    app.agent_runtime
        .get_artifact(org, project, agent, id)
        .await
}

pub(super) async fn get_artifact(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let art = metadata(&app, &ctx, path).await?;
    Ok(with_alias("artifact", serde_json::json!(art)))
}

pub(super) async fn get_artifact_content(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String, String, String)>,
) -> ApiResult<impl IntoResponse> {
    let art = metadata(&app, &ctx, path).await?;
    let bytes = app.agent_runtime.artifact_content(&art).await?;
    let mut headers = download_headers("x-cobordum-file-digest", &art.digest)?;
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&art.content_type)
            .map_err(|_| DomainError::internal("invalid stored content type"))?,
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok((headers, bytes))
}
