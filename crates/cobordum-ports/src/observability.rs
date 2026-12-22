use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::webhook::OtelExporter;
use std::collections::BTreeMap;

/// Prometheus/OpenMetrics instrumentation port.
pub trait MetricsPort: Send + Sync {
    fn record_http_request(&self, method: &str, route: &str, status: u16, duration_secs: f64);
    fn record_model_call(
        &self,
        provider: &str,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
        duration_secs: f64,
        ok: bool,
    );
    fn record_tool_call(&self, tool_name: &str, outcome: &str, duration_secs: f64);
    fn record_contract_verdict(&self, verdict: &str);
    fn record_guardrail_trigger(&self, category: &str, action: &str);
    fn record_audit_entry(&self, category: &str);
    fn record_audit_verification_failure(&self);
    fn inc_active_sse_streams(&self);
    fn dec_active_sse_streams(&self);
    fn inc_active_daemon_sockets(&self);
    fn dec_active_daemon_sockets(&self);
    fn render_prometheus(&self) -> String;
}

/// Email delivery port (console in local dev, SMTP/SendGrid in production).
#[async_trait]
pub trait EmailPort: Send + Sync {
    async fn send_email(&self, to: &str, subject: &str, body_text: &str) -> DomainResult<()>;
}

/// OTLP trace delivery port for per-project OTel Exporters.
#[async_trait]
pub trait OtelDeliveryPort: Send + Sync {
    async fn send_otlp_trace(
        &self,
        exporter: &OtelExporter,
        auth_secret: Option<&str>,
        payload_json: &serde_json::Value,
    ) -> DomainResult<u16>;

    /// Keep resolved secrets separate from serializable exporter configuration.
    async fn send_otlp_with_headers(
        &self,
        exporter: &OtelExporter,
        auth_secret: Option<&str>,
        secret_headers: &BTreeMap<String, String>,
        payload_json: &serde_json::Value,
    ) -> DomainResult<u16> {
        if !secret_headers.is_empty() || !exporter.secret_headers.is_empty() {
            return Err(DomainError::validation(
                "delivery adapter does not support secret headers",
            ));
        }
        self.send_otlp_trace(exporter, auth_secret, payload_json)
            .await
    }
}

/// Outbound Standard Webhooks delivery port.
#[derive(Debug, Clone, Default)]
pub struct GitHubRepositoryPage {
    pub repositories: Vec<serde_json::Value>,
    /// Reported only for an App installation.
    pub total_count: Option<u64>,
    /// The `Link` header names a next page.
    pub has_next: bool,
}

#[async_trait]
pub trait WebhookDeliveryPort: Send + Sync {
    async fn send_webhook(
        &self,
        url: &str,
        delivery_id: &str,
        timestamp_unix: i64,
        signing_secret: Option<&[u8]>,
        body_json: &[u8],
    ) -> DomainResult<u16>;

    /// Retrieve one repository page through the same bounded, policy-checked
    /// transport used by integration delivery. Accepts both the GitHub App
    /// envelope and the plain list returned for an ordinary access token.
    async fn github_repositories(
        &self,
        _url: &str,
        _token: &str,
    ) -> DomainResult<GitHubRepositoryPage> {
        Err(DomainError::new(
            ErrorCode::ServiceUnavailable,
            "GitHub repository discovery unavailable",
        ))
    }
}
