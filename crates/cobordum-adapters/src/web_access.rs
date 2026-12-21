//! SSRF-guarded Web Search (Exa) & Web Fetch adapter with:
//! - Manual hop-by-hop redirect validation against `SsrfPolicy` (max 5 redirects, no IMDS/private bypass)
//! - Single cumulative deadline enforced across all redirect hops & streaming body reads
//! - Pre-dial DNS resolution validation against `SsrfPolicy::is_ip_allowed` (defeats DNS rebinding / nip.io)
//! - Bounded response reader enforcing hard 5 MiB cap (defeats OOM DoS)
//! - Hoisted `OnceLock<Regex>` HTML-to-Markdown and HTML-to-text extractors

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::web_access::{WebAccessPort, WebFetchResult, WebSearchHit};
use regex::Regex;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::time::Instant;
use url::Url;

const MAX_FETCH_BYTES: usize = 5_242_880;
const MAX_EXTRACTED_CHARS: usize = 100_000;
const MAX_REDIRECTS: usize = 5;

struct HtmlRegexes {
    title: Regex,
    script: Regex,
    style: Regex,
    noscript: Regex,
    svg: Regex,
    heading: Regex,
    anchor: Regex,
    list_item: Regex,
    paragraph_break: Regex,
    line_break: Regex,
    inline_code: Regex,
    tags: Regex,
    horizontal_ws: Regex,
    excess_newlines: Regex,
    all_ws: Regex,
}

fn html_regexes() -> Option<&'static HtmlRegexes> {
    static CELL: OnceLock<Option<HtmlRegexes>> = OnceLock::new();
    CELL.get_or_init(|| {
        Some(HtmlRegexes {
            title: Regex::new(r"(?is)<title[^>]*>(.*?)</title>").ok()?,
            script: Regex::new(r"(?is)<script[^>]*>.*?</script>").ok()?,
            style: Regex::new(r"(?is)<style[^>]*>.*?</style>").ok()?,
            noscript: Regex::new(r"(?is)<noscript[^>]*>.*?</noscript>").ok()?,
            svg: Regex::new(r"(?is)<svg[^>]*>.*?</svg>").ok()?,
            heading: Regex::new(r"(?is)<h([1-6])[^>]*>(.*?)</h[1-6]>").ok()?,
            anchor: Regex::new(r#"(?is)<a[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>"#).ok()?,
            list_item: Regex::new(r"(?is)<li[^>]*>(.*?)</li>").ok()?,
            paragraph_break: Regex::new(r"(?is)</?(p|div|section|article|blockquote|tr)[^>]*>")
                .ok()?,
            line_break: Regex::new(r"(?is)<br\s*/?>").ok()?,
            inline_code: Regex::new(r"(?is)<code[^>]*>(.*?)</code>").ok()?,
            tags: Regex::new(r"(?s)<[^>]+>").ok()?,
            horizontal_ws: Regex::new(r"[ \t]+").ok()?,
            excess_newlines: Regex::new(r"\n{3,}").ok()?,
            all_ws: Regex::new(r"\s+").ok()?,
        })
    })
    .as_ref()
}

fn recency_to_start_published_date(recency: &str) -> Option<String> {
    let days = match recency.trim().to_ascii_lowercase().as_str() {
        "day" | "1d" | "24h" => 1,
        "week" | "7d" => 7,
        "month" | "30d" => 30,
        "year" | "365d" => 365,
        _ => return None,
    };
    Some(
        (Utc::now() - ChronoDuration::days(days))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

#[derive(Debug, Clone)]
pub struct HttpWebAccessAdapter {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
    exa_api_key: Option<String>,
}

impl HttpWebAccessAdapter {
    pub fn new(ssrf: SsrfPolicy, exa_api_key: Option<String>) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(30),
            "cobordum-agent/1.0",
        )?;
        Ok(Self {
            client,
            ssrf,
            exa_api_key,
        })
    }

    async fn validate_url_and_dns(&self, raw: &str) -> DomainResult<Url> {
        let parsed = self.ssrf.validate_endpoint_url(raw, "web_fetch")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| DomainError::validation("web_fetch URL missing host"))?;
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addrs = tokio::net::lookup_host((host, port)).await.map_err(|e| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("web_fetch DNS resolution failed: {e}"),
            )
        })?;
        let mut saw_any = false;
        for sock in addrs {
            saw_any = true;
            if !self.ssrf.is_ip_allowed(sock.ip(), port) {
                return Err(DomainError::validation(format!(
                    "web_fetch_address_blocked: resolved IP {} is blocked by SSRF policy",
                    sock.ip()
                )));
            }
        }
        if !saw_any {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "web_fetch DNS returned no addresses",
            ));
        }
        Ok(parsed)
    }
}

#[async_trait]
impl WebAccessPort for HttpWebAccessAdapter {
    async fn web_search(
        &self,
        query: &str,
        num_results: usize,
        recency: Option<&str>,
        domains: &[String],
    ) -> DomainResult<Vec<WebSearchHit>> {
        let Some(api_key) = &self.exa_api_key else {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "web_search_unconfigured: EXA_API_KEY is not set",
            ));
        };
        let mut body = serde_json::json!({
            "query": query,
            "type": "auto",
            "numResults": num_results.clamp(1, 20),
            "contents": {"text": {"maxCharacters": 3000}},
        });
        if let Some(rec) = recency
            && let Some(start_date) = recency_to_start_published_date(rec)
        {
            body["startPublishedDate"] = serde_json::json!(start_date);
        }
        if !domains.is_empty() {
            let inc: Vec<&String> = domains.iter().filter(|d| !d.starts_with('-')).collect();
            let exc: Vec<String> = domains
                .iter()
                .filter_map(|d| d.strip_prefix('-').map(str::to_owned))
                .collect();
            if !inc.is_empty() {
                body["includeDomains"] = serde_json::json!(inc);
            }
            if !exc.is_empty() {
                body["excludeDomains"] = serde_json::json!(exc);
            }
        }
        let resp = self
            .client
            .post("https://api.exa.ai/search")
            .timeout(Duration::from_secs(15))
            .header("X-Api-Key", api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let status = resp.status();
        let bytes = crate::ssrf_http::read_bounded_response(resp, MAX_FETCH_BYTES).await?;
        if !status.is_success() {
            let redacted =
                crate::observability::redact_secrets_for_log(&String::from_utf8_lossy(&bytes));
            let snippet: String = redacted.chars().take(2048).collect();
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("web_search HTTP {status}: {snippet}"),
            ));
        }
        let val: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let mut hits = Vec::new();
        if let Some(arr) = val.get("results").and_then(serde_json::Value::as_array) {
            for r in arr {
                hits.push(WebSearchHit {
                    title: r
                        .get("title")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    url: r
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    snippet: r
                        .get("text")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                });
            }
        }
        Ok(hits)
    }

    async fn web_fetch(
        &self,
        url: &str,
        format: &str,
        timeout_seconds: u64,
    ) -> DomainResult<WebFetchResult> {
        let total_timeout = Duration::from_secs(timeout_seconds.clamp(1, 120));
        let deadline = Instant::now() + total_timeout;
        let mut current = self.validate_url_and_dns(url).await?;

        let resp = {
            let mut hops = 0usize;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        format!("web_fetch timed out after {}s", total_timeout.as_secs()),
                    ));
                }
                let client = if self.ssrf.has_port_scoped_allowlist_entries() {
                    crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                        &self.ssrf,
                        &current,
                        remaining,
                        "cobordum-agent/1.0",
                    )?
                } else {
                    self.client.clone()
                };
                let r = client
                    .get(current.as_str())
                    .timeout(remaining)
                    .send()
                    .await
                    .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
                if r.status().is_redirection() {
                    if hops >= MAX_REDIRECTS {
                        return Err(DomainError::validation(
                            "web_fetch_too_many_redirects: exceeded 5 redirects",
                        ));
                    }
                    let loc = r
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            DomainError::new(
                                ErrorCode::UpstreamUnavailable,
                                "redirect response missing Location header",
                            )
                        })?;
                    let next = current.join(loc).map_err(|e| {
                        DomainError::validation(format!("invalid redirect URL: {e}"))
                    })?;
                    current = self.validate_url_and_dns(next.as_str()).await?;
                    hops += 1;
                    continue;
                }
                break r;
            }
        };

        let status = resp.status();
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("text/plain")
            .to_owned();

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("web_fetch timed out after {}s", total_timeout.as_secs()),
            ));
        }

        let buf = tokio::time::timeout(
            remaining,
            crate::ssrf_http::read_bounded_response(resp, MAX_FETCH_BYTES),
        )
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!(
                    "web_fetch body timed out after {}s",
                    total_timeout.as_secs()
                ),
            )
        })??;

        if !status.is_success() {
            let redacted =
                crate::observability::redact_secrets_for_log(&String::from_utf8_lossy(&buf));
            let preview: String = redacted.chars().take(2048).collect();
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("web_fetch HTTP {status}: {preview}"),
            ));
        }

        let text = String::from_utf8_lossy(&buf).into_owned();
        let (title, extracted) = if ct.to_ascii_lowercase().contains("html") {
            match format.trim().to_ascii_lowercase().as_str() {
                "markdown" | "md" => extract_html_markdown(&text),
                "html" | "raw" => (extract_html_title(&text), text),
                _ => extract_html_text(&text),
            }
        } else {
            (None, text)
        };
        let truncated = extracted.chars().count() > MAX_EXTRACTED_CHARS;
        let content: String = extracted.chars().take(MAX_EXTRACTED_CHARS).collect();
        Ok(WebFetchResult {
            url: current.into(),
            title,
            content_type: ct,
            content,
            truncated,
        })
    }
}

fn strip_non_content_html(html: &str, rx: &HtmlRegexes) -> String {
    let s1 = rx.script.replace_all(html, " ");
    let s2 = rx.style.replace_all(&s1, " ");
    let s3 = rx.noscript.replace_all(&s2, " ");
    rx.svg.replace_all(&s3, " ").into_owned()
}

fn extract_html_title(html: &str) -> Option<String> {
    let rx = html_regexes()?;
    rx.title
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn extract_html_text(html: &str) -> (Option<String>, String) {
    let Some(rx) = html_regexes() else {
        return (None, html.to_owned());
    };
    let title = extract_html_title(html);
    let cleaned = strip_non_content_html(html, rx);
    let plain = rx.tags.replace_all(&cleaned, " ");
    let collapsed = rx.all_ws.replace_all(&plain, " ").trim().to_owned();
    (title, collapsed)
}

fn extract_html_markdown(html: &str) -> (Option<String>, String) {
    let Some(rx) = html_regexes() else {
        return (None, html.to_owned());
    };
    let title = extract_html_title(html);
    let mut s = strip_non_content_html(html, rx);
    s = rx
        .heading
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let level = caps
                .get(1)
                .and_then(|m| m.as_str().parse::<usize>().ok())
                .unwrap_or(1)
                .clamp(1, 6);
            let inner = rx
                .tags
                .replace_all(caps.get(2).map(|m| m.as_str()).unwrap_or(""), "");
            let hashes = "#".repeat(level);
            format!("\n\n{hashes} {}\n\n", inner.trim())
        })
        .into_owned();
    s = rx
        .anchor
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let href = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let label = rx
                .tags
                .replace_all(caps.get(2).map(|m| m.as_str()).unwrap_or(""), "");
            let label_trim = label.trim();
            if label_trim.is_empty() {
                href.to_owned()
            } else {
                format!("[{label_trim}]({href})")
            }
        })
        .into_owned();
    s = rx
        .inline_code
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let inner = rx
                .tags
                .replace_all(caps.get(1).map(|m| m.as_str()).unwrap_or(""), "");
            format!("`{}`", inner.trim())
        })
        .into_owned();
    s = rx
        .list_item
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let inner = rx
                .tags
                .replace_all(caps.get(1).map(|m| m.as_str()).unwrap_or(""), "");
            format!("\n- {}", inner.trim())
        })
        .into_owned();
    s = rx.line_break.replace_all(&s, "\n").into_owned();
    s = rx.paragraph_break.replace_all(&s, "\n\n").into_owned();
    let stripped = rx.tags.replace_all(&s, "");
    let lines: Vec<String> = stripped
        .lines()
        .map(|l| rx.horizontal_ws.replace_all(l, " ").trim().to_owned())
        .collect();
    let joined = lines.join("\n");
    let collapsed = rx
        .excess_newlines
        .replace_all(&joined, "\n\n")
        .trim()
        .to_owned();
    (title, collapsed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn recency_maps_to_iso_start_published_date() {
        for r in ["day", "week", "month", "year"] {
            let dt = recency_to_start_published_date(r).unwrap();
            assert!(chrono::DateTime::parse_from_rfc3339(&dt).is_ok());
        }
        assert!(recency_to_start_published_date("invalid").is_none());
    }

    #[tokio::test]
    async fn web_fetch_honors_markdown_format_and_rejects_non_2xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/page"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(
                    "<html><head><title>Doc</title></head><body><h1>Title</h1><p>See <a href=\"https://example.com\">link</a> and <code>foo()</code></p><ul><li>item1</li></ul></body></html>",
                    "text/html; charset=utf-8",
                ),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/missing"))
            .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
            .mount(&server)
            .await;

        let adapter = HttpWebAccessAdapter::new(
            SsrfPolicy {
                allowlist: vec![],
                allow_loopback: true,
            },
            None,
        )
        .unwrap();

        let md = adapter
            .web_fetch(&format!("{}/page", server.uri()), "markdown", 10)
            .await
            .unwrap();
        assert_eq!(md.title.as_deref(), Some("Doc"));
        assert!(md.content.contains("# Title"));
        assert!(md.content.contains("[link](https://example.com)"));
        assert!(md.content.contains("`foo()`"));
        assert!(md.content.contains("- item1"));

        let txt = adapter
            .web_fetch(&format!("{}/page", server.uri()), "text", 10)
            .await
            .unwrap();
        assert!(!txt.content.contains("# Title"));
        assert!(txt.content.contains("Title"));

        let err = adapter
            .web_fetch(&format!("{}/missing", server.uri()), "text", 10)
            .await
            .unwrap_err();
        assert!(err.message.contains("404"));
    }
}
