use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_domain::webhook::OtelExporter;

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
}

/// Outbound Standard Webhooks delivery port.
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
}
