use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::guardrails::GuardrailPolicy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebFetchResult {
    pub url: String,
    pub title: Option<String>,
    pub content_type: String,
    pub content: String,
    pub truncated: bool,
}

#[async_trait]
pub trait WebAccessPort: Send + Sync {
    async fn web_search(
        &self,
        query: &str,
        num_results: usize,
        recency: Option<&str>,
        domains: &[String],
    ) -> DomainResult<Vec<WebSearchHit>>;

    async fn web_fetch(
        &self,
        url: &str,
        format: &str,
        timeout_seconds: u64,
    ) -> DomainResult<WebFetchResult>;

    /// Adapters that follow redirects must check each destination before dialing.
    async fn web_fetch_with_policy(
        &self,
        url: &str,
        format: &str,
        timeout_seconds: u64,
        policy: &GuardrailPolicy,
    ) -> DomainResult<WebFetchResult> {
        if policy.restricts_web_domains() {
            return Err(DomainError::forbidden(
                "web adapter does not support redirect domain policy",
            ));
        }
        self.web_fetch(url, format, timeout_seconds).await
    }
}
