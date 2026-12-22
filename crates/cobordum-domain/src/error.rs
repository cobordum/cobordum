use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact canonical Cobordum HTTP API error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    ValidationFailed,
    NotAFile,
    Unauthorized,
    MachineTokenNotInjected,
    Forbidden,
    CsrfCheckFailed,
    NotFound,
    PathNotFound,
    Conflict,
    PendingWork,
    NotWakeCapable,
    AgentBacklogFull,
    FileContentConflict,
    FileReadOnly,
    ExpectedDigestRequired,
    IdempotencyKeyConflict,
    StateTransitionConflict,
    ManagedWorkAdmissionDenied,
    ToolCallAlreadyCompleted,
    EditConflict,
    BudgetReached,
    BudgetModelUnpriced,
    ContractViolation,
    Gone,
    DaemonRuntimeUnregistered,
    RequestTooLarge,
    UnsupportedMediaType,
    Unprocessable,
    UpstreamUnavailable,
    RateLimited,
    InternalError,
    ServiceUnavailable,
    AuthenticationUnavailable,
}

impl ErrorCode {
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidRequest | Self::ValidationFailed | Self::NotAFile => 400,
            Self::Unauthorized | Self::MachineTokenNotInjected => 401,
            Self::Forbidden | Self::CsrfCheckFailed | Self::ContractViolation => 403,
            Self::NotFound | Self::PathNotFound => 404,
            Self::Conflict
            | Self::PendingWork
            | Self::NotWakeCapable
            | Self::AgentBacklogFull
            | Self::FileContentConflict
            | Self::FileReadOnly
            | Self::ExpectedDigestRequired
            | Self::IdempotencyKeyConflict
            | Self::StateTransitionConflict
            | Self::ManagedWorkAdmissionDenied
            | Self::ToolCallAlreadyCompleted
            | Self::EditConflict
            | Self::BudgetReached
            | Self::BudgetModelUnpriced => 409,
            Self::Gone | Self::DaemonRuntimeUnregistered => 410,
            Self::RequestTooLarge => 413,
            Self::UnsupportedMediaType => 415,
            Self::Unprocessable => 422,
            Self::UpstreamUnavailable => 424,
            Self::RateLimited => 429,
            Self::InternalError => 500,
            Self::ServiceUnavailable | Self::AuthenticationUnavailable => 503,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Error, Clone)]
#[error("{message}")]
pub struct DomainError {
    pub code: ErrorCode,
    pub message: String,
    pub issues: Vec<ValidationIssue>,
    pub current_digest: Option<String>,
    pub retry_after_seconds: Option<u64>,
    /// A retryable upstream failure was positively identified by the adapter.
    /// A protocol error or a truncated stream may already have incurred work.
    pub transient: bool,
    /// What the model provider charged for a completed response that could not
    /// be used.
    pub billed_usage: Option<Box<crate::events::ModelUsage>>,
}

impl DomainError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            issues: Vec::new(),
            current_digest: None,
            retry_after_seconds: None,
            transient: code == ErrorCode::RateLimited,
            billed_usage: None,
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ValidationFailed, message)
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message)
    }

    pub fn contract_violation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ContractViolation, message)
    }

    pub fn rate_limited(message: impl Into<String>, retry_after_seconds: u64) -> Self {
        let mut err = Self::new(ErrorCode::RateLimited, message);
        err.retry_after_seconds = Some(retry_after_seconds);
        err
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message)
    }

    pub fn with_digest(mut self, digest: impl Into<String>) -> Self {
        self.current_digest = Some(digest.into());
        self
    }

    pub fn with_issues(mut self, issues: Vec<ValidationIssue>) -> Self {
        self.issues = issues;
        self
    }
}

pub type DomainResult<T> = Result<T, DomainError>;
