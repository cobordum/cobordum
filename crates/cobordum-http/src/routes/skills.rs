//! Versioned skill packages. Honor the multipart contract while retaining
//! the original JSON Markdown requests and nested response fields.
use super::owned::{OwnerInput, owner_view};
use super::*;
use axum::extract::{FromRequest, Multipart, multipart::MultipartError};
use cobordum_domain::skill::{MAX_SKILL_ARCHIVE_BYTES, validate_skill_md_size};
use serde_json::{Value, json};

// Multipart headers and owner JSON are outside the archive's byte budget.
pub(super) const SKILL_BODY_LIMIT: usize = MAX_SKILL_ARCHIVE_BYTES + 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacySkill {
    skill_md: String,
    owner_kind: Option<SecretOwnerKind>,
    owner_project_id: Option<String>,
}

enum SkillBody {
    Json(LegacySkill),
    Multipart {
        owner: Option<OwnerInput>,
        archive: Option<Bytes>,
        skill_md: Option<String>,
    },
}

fn multipart_error(err: MultipartError) -> DomainError {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        DomainError::new(
            ErrorCode::RequestTooLarge,
            "skill upload exceeds body limit",
        )
    } else {
        DomainError::invalid_request("malformed skill multipart body")
    }
}

async fn skill_body(req: Request) -> DomainResult<SkillBody> {
    if !has_media_type(req.headers(), "multipart/form-data") {
        let Json(legacy) = Json::<LegacySkill>::from_request(req, &())
            .await
            .map_err(|err| match err.status() {
                StatusCode::UNSUPPORTED_MEDIA_TYPE => DomainError::new(
                    ErrorCode::UnsupportedMediaType,
                    "expected multipart/form-data or JSON",
                ),
                StatusCode::PAYLOAD_TOO_LARGE => DomainError::new(
                    ErrorCode::RequestTooLarge,
                    "skill upload exceeds body limit",
                ),
                _ => DomainError::invalid_request("invalid skill JSON"),
            })?;
        validate_skill_md_size(legacy.skill_md.len())?;
        return Ok(SkillBody::Json(legacy));
    }
    let mut form = Multipart::from_request(req, &())
        .await
        .map_err(|_| DomainError::invalid_request("invalid multipart boundary"))?;
    let (mut owner, mut archive, mut skill_md) = (None, None, None);
    while let Some(field) = form.next_field().await.map_err(multipart_error)? {
        match field.name() {
            Some("owner") if owner.is_none() => {
                let bytes = field.bytes().await.map_err(multipart_error)?;
                owner = Some(
                    serde_json::from_slice(&bytes)
                        .map_err(|_| DomainError::validation("invalid skill owner JSON"))?,
                );
            }
            Some("archive") if archive.is_none() => {
                archive = Some(field.bytes().await.map_err(multipart_error)?);
            }
            Some("skill_md") if skill_md.is_none() => {
                let bytes = field.bytes().await.map_err(multipart_error)?;
                validate_skill_md_size(bytes.len())?;
                skill_md = Some(
                    std::str::from_utf8(&bytes)
                        .map_err(|_| DomainError::validation("SKILL.md must be UTF-8"))?
                        .to_owned(),
                );
            }
            _ => {
                return Err(DomainError::validation(
                    "unknown or repeated skill upload field",
                ));
            }
        }
    }
    Ok(SkillBody::Multipart {
        owner,
        archive,
        skill_md,
    })
}

pub(super) fn skill_summary(skill: &Skill) -> Value {
    json!({
        "id": skill.id,
        "org_id": skill.org_id,
        "name": skill.name,
        "owner": owner_view(skill.owner_kind, skill.owner_project_id, skill.owner_user_id),
        "revision_id": skill.current_revision_id,
        "revision": skill.current_revision_number,
        "description": skill.description,
        "created_at": skill.created_at,
        "updated_at": skill.updated_at,
    })
}

fn skill_detail(skill: Skill) -> Json<Value> {
    let mut detail = skill_summary(&skill);
    let md = skill.skill_md.as_deref().unwrap_or_default();
    detail["skill_md"] = json!(md);
    detail["files"] = Value::Array(
        skill
            .files
            .iter()
            .map(|file| json!({"path":file.path(),"size":file.size(md)}))
            .collect(),
    );
    detail["skill"] = legacy_skill(&skill);
    Json(detail)
}

pub(super) fn legacy_skill(skill: &Skill) -> Value {
    let mut legacy = json!(skill);
    legacy["files"] = json!(skill.file_paths());
    legacy
}

pub(super) async fn create_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path(org_id): Path<String>,
    req: Request,
) -> ApiResult<impl IntoResponse> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let service = &app.secret_skill_memory;
    let skill = match skill_body(req).await? {
        SkillBody::Json(legacy) => {
            let kind = legacy.owner_kind.unwrap_or(SecretOwnerKind::Org);
            let project = legacy
                .owner_project_id
                .as_deref()
                .map(|id| PublicId::parse(IdKind::Project, id))
                .transpose()?;
            let md = legacy.skill_md;
            service
                .create_or_update_skill(
                    &ctx,
                    org,
                    kind,
                    project,
                    &md,
                    Bytes::copy_from_slice(md.as_bytes()),
                )
                .await?
        }
        SkillBody::Multipart {
            owner: Some(owner),
            archive: Some(archive),
            skill_md: None,
        } => {
            let (kind, project) = owner.parts()?;
            service
                .upload_skill(&ctx, org, kind, project, archive)
                .await?
        }
        _ => {
            return Err(
                DomainError::validation("provide owner and archive when creating a skill").into(),
            );
        }
    };
    Ok((StatusCode::CREATED, skill_detail(skill)))
}

pub(super) async fn update_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
    req: Request,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::Skill, &skill_id)?;
    let service = &app.secret_skill_memory;
    let skill = match skill_body(req).await? {
        SkillBody::Json(LegacySkill { skill_md, .. })
        | SkillBody::Multipart {
            owner: None,
            archive: None,
            skill_md: Some(skill_md),
        } => service.update_skill(&ctx, org, id, &skill_md).await?,
        SkillBody::Multipart {
            owner: None,
            archive: Some(archive),
            skill_md: None,
        } => {
            service
                .replace_skill_archive(&ctx, org, id, archive)
                .await?
        }
        _ => {
            return Err(DomainError::validation(
                "provide only archive or skill_md when updating a skill",
            )
            .into());
        }
    };
    Ok(skill_detail(skill))
}

pub(super) async fn get_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::Skill, &skill_id)?;
    Ok(skill_detail(
        app.secret_skill_memory
            .get_owned_skill(&ctx, org, id)
            .await?,
    ))
}

pub(super) async fn delete_skill(
    State(app): State<Application>,
    AuthPrincipal(ctx): AuthPrincipal,
    Path((org_id, skill_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let org = PublicId::parse(IdKind::Organization, &org_id)?;
    let id = PublicId::parse(IdKind::Skill, &skill_id)?;
    app.secret_skill_memory.delete_skill(&ctx, org, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
