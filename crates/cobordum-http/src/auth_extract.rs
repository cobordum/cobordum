use crate::error::ApiError;
use axum::extract::FromRequestParts;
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

impl FromRequestParts<Application> for AuthPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Application,
    ) -> Result<Self, Self::Rejection> {
        let is_mutating = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        let req_path = parts.uri.path();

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
            let ctx = state.auth_org.authenticate_bearer(token, req_path).await?;
            check_api_rate_limit(state, &ctx, is_mutating).await?;
            return Ok(AuthPrincipal(ctx));
        }

        // 2. Browser session cookie + CSRF validation on mutating requests
        // Prioritize `__Host-cobordum_session` over legacy/dev `cobordum_session`.
        if let Some(cookie_hdr) = parts
            .headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
        {
            let mut host_cookie: Option<&str> = None;
            let mut plain_cookie: Option<&str> = None;
            for pair in cookie_hdr.split(';').map(str::trim) {
                if let Some((k, v)) = pair.split_once('=') {
                    let val = v.trim();
                    if val.is_empty() {
                        continue;
                    }
                    if k == "__Host-cobordum_session" && host_cookie.is_none() {
                        host_cookie = Some(val);
                    } else if k == "cobordum_session" && plain_cookie.is_none() {
                        plain_cookie = Some(val);
                    }
                }
            }
            let allow_plain = state.deps.config.allow_insecure_dev_defaults
                && !state.deps.config.public_url.starts_with("https://");
            let session_candidate = if allow_plain {
                host_cookie.or(plain_cookie)
            } else {
                host_cookie
            };
            if let Some(session_val) = session_candidate {
                let csrf = parts
                    .headers
                    .get("x-cobordum-csrf")
                    .and_then(|h| h.to_str().ok());
                let ctx = state
                    .auth_org
                    .authenticate_session(session_val, csrf, is_mutating)
                    .await?;
                check_api_rate_limit(state, &ctx, is_mutating).await?;
                return Ok(AuthPrincipal(ctx));
            }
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
