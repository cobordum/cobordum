use axum::Json;
use axum::extract::MatchedPath;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cobordum_domain::error::{DomainError, ErrorCode};
use serde::Serialize;

#[derive(Debug)]
pub struct ApiError(pub DomainError);

impl From<DomainError> for ApiError {
    fn from(value: DomainError) -> Self {
        Self(value)
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    code: ErrorCode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    issues: &'a Vec<cobordum_domain::error::ValidationIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_digest: &'a Option<String>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.code.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = ErrorBody {
            error: &self.0.message,
            code: self.0.code,
            issues: &self.0.issues,
            current_digest: &self.0.current_digest,
        };
        let mut resp = (status, Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(ra) = self.0.retry_after_seconds
            && let Ok(val) = HeaderValue::from_str(&ra.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// Axum extractors and the outer body limiter reject some requests before
/// the handler can produce an ApiError. Never read or echo the diagnostic
/// body, which can include submitted values. Keep typed and streaming
/// responses intact, as well as the headers set by other middleware.
pub(crate) async fn v1_rejection(path: Option<MatchedPath>, mut response: Response) -> Response {
    let (code, message) = match response.status() {
        StatusCode::BAD_REQUEST => (
            ErrorCode::InvalidRequest,
            "invalid request parameters or body",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => (
            ErrorCode::RequestTooLarge,
            "request body exceeds size limit",
        ),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            ErrorCode::UnsupportedMediaType,
            "unsupported request content type",
        ),
        StatusCode::UNPROCESSABLE_ENTITY => (
            ErrorCode::Unprocessable,
            "request body does not match the expected format",
        ),
        _ => return response,
    };
    if path.is_none_or(|p| !p.as_str().starts_with("/api/v1/"))
        || !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/plain"))
    {
        return response;
    }

    let (json, body) = ApiError(DomainError::new(code, message))
        .into_response()
        .into_parts();
    response.headers_mut().remove(header::CONTENT_LENGTH);
    response.headers_mut().extend(json.headers);
    *response.body_mut() = body;
    response
}
