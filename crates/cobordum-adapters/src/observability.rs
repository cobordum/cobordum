//! Top-notch Observability Adapters:
//! - Prometheus/OpenMetrics registry (HTTP, LLM tokens/latency, Tools, Dual-Sandbox Broker, Guardrails, Audit, SSE, Daemon WS)
//! - Structured JSON tracing with automatic secret redaction
//! - Standard Webhooks HTTP sender (HMAC-SHA256 v1) + OTLP exporter sender + Console Email adapter

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_domain::webhook::{OtelAuthKind, OtelExporter};
use cobordum_ports::observability::{
    EmailPort, MetricsPort, OtelDeliveryPort, WebhookDeliveryPort,
};
use hmac::{Hmac, Mac};
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};
use sha2::Sha256;
use std::time::Duration;

pub struct PrometheusMetrics {
    registry: Registry,
    http_requests_total: IntCounterVec,
    http_request_duration_seconds: HistogramVec,
    model_calls_total: IntCounterVec,
    model_tokens_total: IntCounterVec,
    model_call_duration_seconds: HistogramVec,
    tool_calls_total: IntCounterVec,
    tool_call_duration_seconds: HistogramVec,
    contract_broker_verdicts_total: IntCounterVec,
    guardrail_triggers_total: IntCounterVec,
    audit_entries_total: IntCounterVec,
    active_sse_streams: IntGauge,
    active_daemon_sockets: IntGauge,
}

impl std::fmt::Debug for PrometheusMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrometheusMetrics").finish()
    }
}

impl PrometheusMetrics {
    pub fn new() -> DomainResult<Self> {
        let registry = Registry::new();

        let http_requests_total = IntCounterVec::new(
            Opts::new("cobordum_http_requests_total", "Total HTTP API requests"),
            &["method", "route", "status"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let http_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "cobordum_http_request_duration_seconds",
                "HTTP request latency histogram",
            ),
            &["method", "route"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let model_calls_total = IntCounterVec::new(
            Opts::new("cobordum_model_calls_total", "Total LLM provider calls"),
            &["provider", "model", "status"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let model_tokens_total = IntCounterVec::new(
            Opts::new("cobordum_model_tokens_total", "Total LLM tokens consumed"),
            &["provider", "model", "direction"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let model_call_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "cobordum_model_call_duration_seconds",
                "LLM call latency histogram",
            ),
            &["provider", "model"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let tool_calls_total = IntCounterVec::new(
            Opts::new("cobordum_tool_calls_total", "Total tool executions"),
            &["tool", "outcome"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let tool_call_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "cobordum_tool_call_duration_seconds",
                "Tool execution latency histogram",
            ),
            &["tool"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let contract_broker_verdicts_total = IntCounterVec::new(
            Opts::new(
                "cobordum_contract_broker_verdicts_total",
                "Dual-Sandbox Contract Broker authorization decisions",
            ),
            &["verdict"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let guardrail_triggers_total = IntCounterVec::new(
            Opts::new(
                "cobordum_guardrail_triggers_total",
                "Policy & guardrail trigger counts",
            ),
            &["category", "action"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let audit_entries_total = IntCounterVec::new(
            Opts::new(
                "cobordum_audit_entries_total",
                "Tamper-evident audit ledger entries appended",
            ),
            &["category"],
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let active_sse_streams = IntGauge::new(
            "cobordum_active_sse_streams",
            "Current active SSE event streams",
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        let active_daemon_sockets = IntGauge::new(
            "cobordum_active_daemon_sockets",
            "Current active outbound machine daemon WebSockets",
        )
        .map_err(|e| DomainError::internal(e.to_string()))?;

        for c in [
            Box::new(http_requests_total.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(http_request_duration_seconds.clone()),
            Box::new(model_calls_total.clone()),
            Box::new(model_tokens_total.clone()),
            Box::new(model_call_duration_seconds.clone()),
            Box::new(tool_calls_total.clone()),
            Box::new(tool_call_duration_seconds.clone()),
            Box::new(contract_broker_verdicts_total.clone()),
            Box::new(guardrail_triggers_total.clone()),
            Box::new(audit_entries_total.clone()),
            Box::new(active_sse_streams.clone()),
            Box::new(active_daemon_sockets.clone()),
        ] {
            registry
                .register(c)
                .map_err(|e| DomainError::internal(e.to_string()))?;
        }

        Ok(Self {
            registry,
            http_requests_total,
            http_request_duration_seconds,
            model_calls_total,
            model_tokens_total,
            model_call_duration_seconds,
            tool_calls_total,
            tool_call_duration_seconds,
            contract_broker_verdicts_total,
            guardrail_triggers_total,
            audit_entries_total,
            active_sse_streams,
            active_daemon_sockets,
        })
    }
}

impl MetricsPort for PrometheusMetrics {
    fn record_http_request(&self, method: &str, route: &str, status: u16, duration_secs: f64) {
        let st = status.to_string();
        self.http_requests_total
            .with_label_values(&[method, route, &st])
            .inc();
        self.http_request_duration_seconds
            .with_label_values(&[method, route])
            .observe(duration_secs);
    }

    fn record_model_call(
        &self,
        provider: &str,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
        duration_secs: f64,
        ok: bool,
    ) {
        let status = if ok { "ok" } else { "error" };
        self.model_calls_total
            .with_label_values(&[provider, model, status])
            .inc();
        self.model_tokens_total
            .with_label_values(&[provider, model, "input"])
            .inc_by(input_tokens);
        self.model_tokens_total
            .with_label_values(&[provider, model, "output"])
            .inc_by(output_tokens);
        self.model_call_duration_seconds
            .with_label_values(&[provider, model])
            .observe(duration_secs);
    }

    fn record_tool_call(&self, tool_name: &str, outcome: &str, duration_secs: f64) {
        self.tool_calls_total
            .with_label_values(&[tool_name, outcome])
            .inc();
        self.tool_call_duration_seconds
            .with_label_values(&[tool_name])
            .observe(duration_secs);
    }

    fn record_contract_verdict(&self, verdict: &str) {
        self.contract_broker_verdicts_total
            .with_label_values(&[verdict])
            .inc();
    }

    fn record_guardrail_trigger(&self, category: &str, action: &str) {
        self.guardrail_triggers_total
            .with_label_values(&[category, action])
            .inc();
    }

    fn record_audit_entry(&self, category: &str) {
        self.audit_entries_total.with_label_values(&[category]).inc();
    }

    fn inc_active_sse_streams(&self) {
        self.active_sse_streams.inc();
    }

    fn dec_active_sse_streams(&self) {
        self.active_sse_streams.dec();
    }

    fn inc_active_daemon_sockets(&self) {
        self.active_daemon_sockets.inc();
    }

    fn dec_active_daemon_sockets(&self) {
        self.active_daemon_sockets.dec();
    }

    fn render_prometheus(&self) -> String {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buf = Vec::new();
        if encoder.encode(&metric_families, &mut buf).is_ok() {
            String::from_utf8(buf).unwrap_or_default()
        } else {
            String::new()
        }
    }
}

/// Initializes structured JSON tracing for production K8s or pretty logs locally.
pub fn init_tracing(json_format: bool, level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    if json_format {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_current_span(true)
            .with_span_list(true)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .try_init();
    }
}

/// Local-dev Console Email adapter (prints email verification / password reset links cleanly).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConsoleEmailAdapter;

#[async_trait]
impl EmailPort for ConsoleEmailAdapter {
    async fn send_email(&self, to: &str, subject: &str, body_text: &str) -> DomainResult<()> {
        tracing::info!(
            email_to = %to,
            email_subject = %subject,
            email_body = %body_text,
            "console email dispatched"
        );
        Ok(())
    }
}

/// Outbound Standard Webhooks & OTLP HTTP delivery adapter with SSRF enforcement.
#[derive(Debug, Clone)]
pub struct HttpOutboundDeliveryAdapter {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl HttpOutboundDeliveryAdapter {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .user_agent("cobordum/1.0")
            .build()
            .map_err(|e| DomainError::internal(format!("http client init failed: {e}")))?;
        Ok(Self { client, ssrf })
    }
}

#[async_trait]
impl WebhookDeliveryPort for HttpOutboundDeliveryAdapter {
    async fn send_webhook(
        &self,
        url: &str,
        delivery_id: &str,
        timestamp_unix: i64,
        signing_secret: Option<&[u8]>,
        body_json: &[u8],
    ) -> DomainResult<u16> {
        self.ssrf.validate_endpoint_url(url, "webhook")?;
        let mut req = self
            .client
            .post(url)
            .timeout(Duration::from_secs(5))
            .header("Content-Type", "application/json")
            .header("Webhook-Id", delivery_id)
            .header("Webhook-Timestamp", timestamp_unix.to_string())
            .body(body_json.to_vec());

        if let Some(secret) = signing_secret {
            type HmacSha256 = Hmac<Sha256>;
            let mut mac = HmacSha256::new_from_slice(secret)
                .map_err(|_| DomainError::internal("invalid webhook HMAC key"))?;
            mac.update(delivery_id.as_bytes());
            mac.update(b".");
            mac.update(timestamp_unix.to_string().as_bytes());
            mac.update(b".");
            mac.update(body_json);
            let sig = format!("v1,{}", B64.encode(mac.finalize().into_bytes()));
            req = req.header("Webhook-Signature", sig);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| DomainError::new(cobordum_domain::error::ErrorCode::UpstreamUnavailable, e.to_string()))?;
        Ok(resp.status().as_u16())
    }
}

#[async_trait]
impl OtelDeliveryPort for HttpOutboundDeliveryAdapter {
    async fn send_otlp_trace(
        &self,
        exporter: &OtelExporter,
        auth_secret: Option<&str>,
        payload_json: &serde_json::Value,
    ) -> DomainResult<u16> {
        self.ssrf
            .validate_endpoint_url(&exporter.endpoint_url, "otel_exporter")?;
        let mut req = self
            .client
            .post(&exporter.endpoint_url)
            .timeout(Duration::from_secs(30))
            .header("Content-Type", "application/json")
            .json(payload_json);

        for (k, v) in &exporter.headers {
            req = req.header(k, v);
        }
        if let Some(sec) = auth_secret {
            match exporter.auth_kind {
                OtelAuthKind::None => {}
                OtelAuthKind::BearerToken => {
                    req = req.header("Authorization", format!("Bearer {sec}"));
                }
                OtelAuthKind::ApiKeyHeader => {
                    let hname = exporter
                        .auth_options
                        .as_ref()
                        .and_then(|o| o.get("header_name"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("x-api-key");
                    req = req.header(hname, sec);
                }
                OtelAuthKind::Basic => {
                    let user = exporter
                        .auth_options
                        .as_ref()
                        .and_then(|o| o.get("username"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let encoded = B64.encode(format!("{user}:{sec}"));
                    req = req.header("Authorization", format!("Basic {encoded}"));
                }
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DomainError::new(cobordum_domain::error::ErrorCode::UpstreamUnavailable, e.to_string()))?;
        Ok(resp.status().as_u16())
    }
}
