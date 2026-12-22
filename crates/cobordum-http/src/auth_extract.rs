use crate::error::ApiError;
use axum::extract::{FromRequestParts, OriginalUri};
use axum::http::HeaderMap;
use axum::http::Method;
use axum::http::request::Parts;
use cobordum_app::Application;
use cobordum_domain::error::{DomainError, ErrorCode};
use cobordum_domain::rbac::AuthContext;

/// Extracts and authenticates `AuthContext` from either `Authorization: Bearer ...`
/// (scoping `provider-injected` strictly to `/api/v1/daemon/*` and `oauth` strictly to `/mcp` + `/api/auth/userinfo`)
/// or browser session cookie + CSRF validation on mutating requests.
#[derive(Debug, Clone)]
pub struct AuthPrincipal(pub AuthContext);

/// Only the row ID travels past authentication. The bearer itself never
/// enters a runtime, an audit record or a WebSocket task.
#[derive(Debug, Clone)]
pub struct DaemonTokenId(pub String);

impl FromRequestParts<Application> for DaemonTokenId {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _: &Application,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| ApiError(DomainError::forbidden("daemon token required")))
    }
}

impl FromRequestParts<Application> for AuthPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Application,
    ) -> Result<Self, Self::Rejection> {
        let is_mutating = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        // Axum strips /api/v1 before entering the nested router.
        let req_path = parts
            .extensions
            .get::<OriginalUri>()
            .map_or_else(|| parts.uri.path(), |uri| uri.0.path());

        // 1. Bearer token authentication
        if let Some(auth_hdr) = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            && let Some(raw_token) = auth_hdr.strip_prefix("Bearer ").map(str::trim)
        {
            let token = if raw_token == "provider-injected" {
                if !req_path.starts_with("/api/v1/daemon/") {
                    return Err(ApiError(DomainError::forbidden(
                        "provider-injected tokens are restricted to daemon endpoints",
                    )));
                }
                parts
                    .headers
                    .get("x-cobordum-machine-token")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        ApiError(DomainError::new(
                            ErrorCode::MachineTokenNotInjected,
                            "X-Cobordum-Machine-Token header missing",
                        ))
                    })?
            } else {
                raw_token
            };
            let (ctx, oauth, credential) = state
                .auth_org
                .authenticate_bearer_scoped(token, req_path)
                .await?;
            if let Some(id) = credential.daemon_token_id() {
                parts.extensions.insert(DaemonTokenId(id.to_owned()));
            }
            parts.extensions.insert(credential);
            if let Some(scope) = oauth {
                parts.extensions.insert(scope);
            }
            check_api_rate_limit(state, &ctx, is_mutating).await?;
            return Ok(AuthPrincipal(ctx));
        }

        if let Some(token) = session_cookie(state, &parts.headers) {
            let csrf = parts
                .headers
                .get("x-cobordum-csrf")
                .and_then(|h| h.to_str().ok());
            let (ctx, credential) = state
                .auth_org
                .authenticate_session_scoped(token, csrf, is_mutating)
                .await?;
            parts.extensions.insert(credential);
            check_api_rate_limit(state, &ctx, is_mutating).await?;
            return Ok(AuthPrincipal(ctx));
        }

        Err(ApiError(DomainError::unauthorized(
            "missing or invalid authentication credentials",
        )))
    }
}

async fn check_api_rate_limit(
    state: &Application,
    ctx: &AuthContext,
    is_mutating: bool,
) -> Result<(), ApiError> {
    let bucket = format!(
        "api:{}:{}",
        if is_mutating { "w" } else { "r" },
        ctx.principal_id.encode()
    );
    let limit = if is_mutating { 50_000 } else { 100_000 };
    let decision = state
        .deps
        .rate_limiter
        .check(&bucket, limit, 3600, 1000)
        .await?;
    if !decision.allowed {
        return Err(ApiError(DomainError::rate_limited(
            "API rate limit exceeded",
            decision.retry_after_seconds,
        )));
    }
    Ok(())
}

/// Logout and request authentication must select the same cookie.
pub(crate) fn session_cookie<'a>(app: &Application, headers: &'a HeaderMap) -> Option<&'a str> {
    cookie(app, headers, "cobordum_session")
}

/// Accept the plain cookie only for local HTTP development, even when it
/// comes first. Only the prefixed one is certain to come from this origin.
pub(crate) fn cookie<'a>(
    app: &Application,
    headers: &'a HeaderMap,
    wanted: &str,
) -> Option<&'a str> {
    let allow_plain = app.deps.config.allow_insecure_dev_defaults
        && !app.deps.config.public_url.starts_with("https://");
    let mut plain = None;
    for header in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = header.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let Some((name, value)) = part.trim().split_once('=') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            if name.strip_prefix("__Host-") == Some(wanted) {
                return Some(value);
            }
            if allow_plain && name == wanted && plain.is_none() {
                plain = Some(value);
            }
        }
    }
    plain
}
