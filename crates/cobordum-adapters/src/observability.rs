//! Top-notch Observability Adapters:
//! - Prometheus/OpenMetrics registry (HTTP, LLM tokens/latency, Tools, Dual-Sandbox Broker, Guardrails, Audit, SSE, Daemon WS)
//! - Structured JSON tracing with automatic secret redaction
//! - Standard Webhooks HTTP sender (HMAC-SHA256 v1) + OTLP exporter sender + Console Email adapter

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_domain::webhook::{OtelAuthKind, OtelExporter};
use cobordum_ports::observability::{
    EmailPort, MetricsPort, OtelDeliveryPort, WebhookDeliveryPort,
};
use hmac::{Hmac, Mac};
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};
use regex::Regex;
use sha2::Sha256;
use std::sync::OnceLock;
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

struct LogSecretRegexes {
    bearer: Regex,
    cobordum_tokens: Regex,
    provider_keys: Regex,
    kv_secrets: Regex,
}

fn log_secret_regexes() -> Option<&'static LogSecretRegexes> {
    static CELL: OnceLock<Option<LogSecretRegexes>> = OnceLock::new();
    CELL.get_or_init(|| {
        Some(LogSecretRegexes {
            bearer: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/=]{8,}").ok()?,
            cobordum_tokens: Regex::new(r"\bcbd[a-z]?_[A-Za-z0-9_\-]{6,}").ok()?,
            provider_keys: Regex::new(
                r"\b(sk-ant-[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})",
            )
            .ok()?,
            kv_secrets: Regex::new(
                r#"(?i)\b(token|reset_token|verification_token|verify_token|secret|password|api_key|apikey|access_token|refresh_token)\s*([=:])\s*([^\s&"',;]+)"#,
            )
            .ok()?,
        })
    })
    .as_ref()
}

/// Redacts bearer tokens, Cobordum tokens, API keys, and sensitive query/key-value secrets
/// before writing strings into structured logs or diagnostics.
pub fn redact_secrets_for_log(input: &str) -> String {
    let Some(rx) = log_secret_regexes() else {
        return "[REDACTED]".to_owned();
    };
    let s1 = rx.bearer.replace_all(input, "Bearer [REDACTED]");
    let s2 = rx.cobordum_tokens.replace_all(&s1, "[REDACTED_COBORDUM_TOKEN]");
    let s3 = rx.provider_keys.replace_all(&s2, "[REDACTED_API_KEY]");
    rx.kv_secrets
        .replace_all(&s3, "$1$2[REDACTED]")
        .into_owned()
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

/// Local-dev Console Email adapter. Redacts verification/reset tokens and sensitive body contents
/// in logs unless `COBORDUM_LOG_EMAIL_BODIES=1` is explicitly set in local dev.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConsoleEmailAdapter;

#[async_trait]
impl EmailPort for ConsoleEmailAdapter {
    async fn send_email(&self, to: &str, subject: &str, body_text: &str) -> DomainResult<()> {
        let log_raw = std::env::var("COBORDUM_LOG_EMAIL_BODIES")
            .ok()
            .as_deref()
            == Some("1");
        let logged_body = if log_raw {
            body_text.to_owned()
        } else {
            redact_secrets_for_log(body_text)
        };
        tracing::info!(
            email_to = %to,
            email_subject = %subject,
            email_body = %logged_body,
            redacted = !log_raw,
            "console email dispatched"
        );
        Ok(())
    }
}

/// Production HTTP Email API adapter (e.g. Resend / Postmark / Mailgun / custom transactional relay)
/// with SSRF validation and bounded response draining.
#[derive(Debug, Clone)]
pub struct HttpEmailAdapter {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
    endpoint_url: String,
    from_address: String,
    api_token: Option<String>,
}

impl HttpEmailAdapter {
    pub fn new(
        ssrf: SsrfPolicy,
        endpoint_url: String,
        from_address: String,
        api_token: Option<String>,
    ) -> DomainResult<Self> {
        ssrf.validate_endpoint_url(&endpoint_url, "email_provider")?;
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(15),
            "cobordum-email/1.0",
        )?;
        Ok(Self {
            client,
            ssrf,
            endpoint_url,
            from_address,
            api_token,
        })
    }

    fn client_for_url(&self, url: &url::Url) -> DomainResult<reqwest::Client> {
        if self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                &self.ssrf,
                url,
                Duration::from_secs(15),
                "cobordum-email/1.0",
            )
        } else {
            Ok(self.client.clone())
        }
    }
}

#[async_trait]
impl EmailPort for HttpEmailAdapter {
    async fn send_email(&self, to: &str, subject: &str, body_text: &str) -> DomainResult<()> {
        let parsed = self
            .ssrf
            .validate_endpoint_url(&self.endpoint_url, "email_provider")?;
        let client = self.client_for_url(&parsed)?;
        let payload = serde_json::json!({
            "from": self.from_address,
            "to": to,
            "subject": subject,
            "text": body_text,
        });
        let mut req = client.post(parsed.as_str()).json(&payload);
        if let Some(tok) = &self.api_token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status();
        let bytes = crate::ssrf_http::read_bounded_response(resp, 64 * 1024)
            .await
            .unwrap_or_default();
        if !status.is_success() {
            let snippet = redact_secrets_for_log(&String::from_utf8_lossy(&bytes));
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("email provider HTTP {status}: {snippet}"),
            ));
        }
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
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(15),
            "cobordum/1.0",
        )?;
        Ok(Self { client, ssrf })
    }

    fn client_for_url(&self, url: &url::Url, timeout: Duration) -> DomainResult<reqwest::Client> {
        if self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                &self.ssrf,
                url,
                timeout,
                "cobordum/1.0",
            )
        } else {
            Ok(self.client.clone())
        }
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
        let parsed = self.ssrf.validate_endpoint_url(url, "webhook")?;
        let client = self.client_for_url(&parsed, Duration::from_secs(5))?;
        let mut req = client
            .post(parsed.as_str())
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
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status().as_u16();
        let _ = crate::ssrf_http::read_bounded_response(resp, 64 * 1024).await;
        Ok(status)
    }
}

fn is_forbidden_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

#[async_trait]
impl OtelDeliveryPort for HttpOutboundDeliveryAdapter {
    async fn send_otlp_trace(
        &self,
        exporter: &OtelExporter,
        auth_secret: Option<&str>,
        payload_json: &serde_json::Value,
    ) -> DomainResult<u16> {
        let parsed = self
            .ssrf
            .validate_endpoint_url(&exporter.endpoint_url, "otel_exporter")?;
        let client = self.client_for_url(&parsed, Duration::from_secs(30))?;
        let mut req = client
            .post(parsed.as_str())
            .timeout(Duration::from_secs(30))
            .header("Content-Type", "application/json")
            .json(payload_json);

        for (k, v) in &exporter.headers {
            if is_forbidden_hop_by_hop_header(k) {
                return Err(DomainError::validation(format!(
                    "forbidden hop-by-hop OTLP header '{k}'"
                )));
            }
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
                    if is_forbidden_hop_by_hop_header(hname) {
                        return Err(DomainError::validation(format!(
                            "forbidden hop-by-hop OTLP auth header '{hname}'"
                        )));
                    }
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
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status().as_u16();
        let _ = crate::ssrf_http::read_bounded_response(resp, 64 * 1024).await;
        Ok(status)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_domain::public_id::{IdKind, PublicId};
    use std::collections::BTreeMap;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn redacts_tokens_and_keys_in_logs() {
        let raw = "Verify at https://app.cobordum.dev/verify?token=secret123456 with Bearer eyJhbGciOiJIUzI1NiJ9.abc and cbdm_live_xyz987 and sk-ant-abcdefghijklmnop";
        let redacted = redact_secrets_for_log(raw);
        assert!(!redacted.contains("secret123456"));
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!redacted.contains("cbdm_live_xyz987"));
        assert!(!redacted.contains("sk-ant-abcdefghijklmnop"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn http_email_adapter_and_otlp_hop_by_hop_header_blocking() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/emails"))
            .and(header("Authorization", "Bearer mail-token"))
            .respond_with(ResponseTemplate::new(202).set_body_string("{\"id\":\"msg_1\"}"))
            .mount(&server)
            .await;

        let ssrf = SsrfPolicy {
            allowlist: vec![],
            allow_loopback: true,
        };
        let mailer = HttpEmailAdapter::new(
            ssrf.clone(),
            format!("{}/emails", server.uri()),
            "noreply@cobordum.dev".to_owned(),
            Some("mail-token".to_owned()),
        )
        .unwrap();
        mailer
            .send_email("user@example.com", "Verify", "Click link")
            .await
            .unwrap();

        let outbound = HttpOutboundDeliveryAdapter::new(ssrf).unwrap();
        let mut bad_headers = BTreeMap::new();
        bad_headers.insert("Host".to_owned(), "evil.internal".to_owned());
        let exporter = OtelExporter {
            id: PublicId::new(IdKind::OtelExporter),
            org_id: PublicId::new(IdKind::Organization),
            project_id: PublicId::new(IdKind::Project),
            name: "test".to_owned(),
            endpoint_url: format!("{}/v1/traces", server.uri()),
            variant: cobordum_domain::webhook::OtelExporterVariant::Otel,
            encoding: cobordum_domain::webhook::OtelExporterEncoding::Json,
            auth_kind: OtelAuthKind::None,
            auth_options: None,
            credential_secret_id: None,
            headers: bad_headers,
            secret_headers: BTreeMap::new(),
            sample_percent: 100.0,
            enabled: true,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let err = outbound
            .send_otlp_trace(&exporter, None, &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(err.message.contains("forbidden hop-by-hop"));

        // Verify port-scoped SSRF allowlist works cleanly for OTLP and webhook delivery
        let server_url = url::Url::parse(&server.uri()).unwrap();
        let port = server_url.port().unwrap();
        let port_scoped_ssrf =
            SsrfPolicy::parse_allowlist(&format!("127.0.0.1:{port}"), false).unwrap();
        let scoped_outbound = HttpOutboundDeliveryAdapter::new(port_scoped_ssrf).unwrap();
        Mock::given(method("POST"))
            .and(path("/v1/traces"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let mut good_exporter = exporter;
        good_exporter.headers.clear();
        let status = scoped_outbound
            .send_otlp_trace(&good_exporter, None, &serde_json::json!({"spans": []}))
            .await
            .unwrap();
        assert_eq!(status, 200);
    }
}
