use async_trait::async_trait;
use cobordum_domain::error::DomainResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after_seconds: u64,
    pub remaining: u64,
}

/// GCRA token-bucket rate limiter port (in-memory locally, Postgres-backed in K8s — zero Redis).
#[async_trait]
pub trait RateLimiterPort: Send + Sync {
    async fn check(
        &self,
        bucket_key: &str,
        limit_per_window: u64,
        window_seconds: u64,
        burst: u64,
    ) -> DomainResult<RateLimitDecision>;
}
