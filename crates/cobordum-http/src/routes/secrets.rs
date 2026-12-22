//! Accept either a complete typed write or the original flat Rust request.
//! Mixing them is ambiguous and must never implicitly choose a different owner.
use super::owned::{OwnerInput, secret_view};
use super::*;
use cobordum_domain::secret::SecretMaterial;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateSecretReq {
    name: String,
    owner: Option<OwnerInput>,
    material: Option<SecretMaterial>,
    #[serde(default)]
    metadata: Value,
    kind: Option<SecretKind>,
    owner_kind: Option<SecretOwnerKind>,
    owner_project_id: Option<String>,
    payload: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchSecretReq {
    name: Option<String>,
    metadata: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddSecretVersionReq {
    material: Option<SecretMaterial>,
    payload: Option<BTreeMap<String, String>>,
}

fn ids((org, secret): (String, String)) -> DomainResult<(PublicId, PublicId)> {
    Ok((
        PublicId::parse(IdKind::Organization, &org)?,
        PublicId::parse(IdKind::Secret, &secret)?,
    ))
}

pub(super) async fn create_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org): Path<String>,
    Json(req): Json<CreateSecretReq>,
) -> ApiResult<impl IntoResponse> {
    let org = PublicId::parse(IdKind::Organization, &org)?;
    let ((owner, project), (kind, payload)) = match (req.owner, req.material, req.payload) {
        (Some(owner), Some(material), None)
            if req.kind.is_none() && req.owner_kind.is_none() && req.owner_project_id.is_none() =>
        {
            (owner.parts()?, material.into_payload(app.deps.clock.now())?)
        }
        (None, None, Some(payload)) => {
            let project = req
                .owner_project_id
                .as_deref()
                .map(|p| PublicId::parse(IdKind::Project, p))
                .transpose()?;
            (
                (req.owner_kind.unwrap_or(SecretOwnerKind::Org), project),
                (req.kind.unwrap_or(SecretKind::Generic), payload),
            )
        }
        _ => {
            return Err(
                DomainError::validation("supply one complete secret owner and material").into(),
            );
        }
    };
    let meta = app
        .secret_skill_memory
        .create_secret(
            &ctx,
            org,
            &req.name,
            kind,
            owner,
            project,
            payload,
            req.metadata,
        )
        .await?;
    Ok((StatusCode::CREATED, secret_view(&meta)))
}

pub(super) async fn get_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (org, id) = ids(path)?;
    Ok(secret_view(
        &app.secret_skill_memory
            .get_owned_secret(&ctx, org, id)
            .await?,
    ))
}

pub(super) async fn patch_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Json(req): Json<PatchSecretReq>,
) -> ApiResult<Json<Value>> {
    let (org, id) = ids(path)?;
    let meta = app
        .secret_skill_memory
        .patch_secret(&ctx, org, id, req.name.as_deref(), req.metadata)
        .await?;
    Ok(secret_view(&meta))
}

pub(super) async fn delete_secret(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (org, id) = ids(path)?;
    app.secret_skill_memory.delete_secret(&ctx, org, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn add_secret_version(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(path): Path<(String, String)>,
    Json(req): Json<AddSecretVersionReq>,
) -> ApiResult<Json<Value>> {
    let (org, id) = ids(path)?;
    let (kind, payload) = match (req.material, req.payload) {
        (Some(material), None) => {
            let (kind, payload) = material.into_payload(app.deps.clock.now())?;
            (Some(kind), payload)
        }
        (None, Some(payload)) => (None, payload),
        _ => return Err(DomainError::validation("supply exactly one secret material").into()),
    };
    let meta = app
        .secret_skill_memory
        .rotate_secret(&ctx, org, id, kind, payload)
        .await?;
    let mut response = secret_view(&meta);
    response.0["status"] = "rotated".into();
    Ok(response)
}
