//! Browser routes for sign-in through an external OpenID Connect provider.
use super::*;
use crate::auth_extract::cookie;
use axum::response::Redirect;
use cobordum_app::auth_org_service::OIDC_SIGN_IN_SECONDS;

const COOKIE: &str = "cobordum_oidc";

#[derive(Deserialize)]
pub(super) struct StartParams {
    return_to: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct CallbackParams {
    state: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

fn pending_cookie(app: &Application, value: &str, max_age: i64) -> DomainResult<HeaderValue> {
    let (name, secure) = cookie_name(app, COOKIE);
    HeaderValue::from_str(&format!(
        "{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure}"
    ))
    .map_err(|e| DomainError::internal(e.to_string()))
}

/// Neither route knows who is calling, and each can make a provider request.
async fn limit(app: &Application, step: &str) -> DomainResult<()> {
    let message = "too many sign-in attempts; try again later";
    limit_attempts(app, &format!("auth:oidc:{step}"), 600, message).await
}

pub(super) async fn start(
    State(app): State<Application>,
    Query(params): Query<StartParams>,
) -> ApiResult<impl IntoResponse> {
    limit(&app, "start").await?;
    let start = app.auth_org.start_oidc(params.return_to.as_deref()).await?;
    let cookie = pending_cookie(&app, &start.pending, OIDC_SIGN_IN_SECONDS)?;
    Ok((
        [
            (header::SET_COOKIE, cookie),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Redirect::to(&start.url),
    ))
}

pub(super) async fn callback(
    State(app): State<Application>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> ApiResult<Response> {
    limit(&app, "callback").await?;
    let pending = cookie(&app, &headers, COOKIE).unwrap_or_default();
    let answer = params
        .code
        .as_deref()
        .ok_or(params.error.as_deref().unwrap_or("no code"));
    let (tokens, return_to) = app
        .auth_org
        .finish_oidc(pending, &params.state, params.iss.as_deref(), answer)
        .await?;
    let done = pending_cookie(&app, "", 0)?;
    let mut response = match return_to {
        Some(path) => (session_cookies(&app, &tokens), Redirect::to(&path)).into_response(),
        None => session_cookie_response(&app, tokens).into_response(),
    };
    let headers = response.headers_mut();
    headers.append(header::SET_COOKIE, done);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
