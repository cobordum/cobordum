//! SSRF-guarded Web Search (Exa) & Web Fetch adapter.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::web_access::{WebAccessPort, WebFetchResult, WebSearchHit};
use regex::Regex;
use std::time::Duration;

const MAX_FETCH_BYTES: usize = 5_242_880;
const MAX_EXTRACTED_CHARS: usize = 100_000;

#[derive(Debug, Clone)]
pub struct HttpWebAccessAdapter {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
    exa_api_key: Option<String>,
}

impl HttpWebAccessAdapter {
    pub fn new(ssrf: SsrfPolicy, exa_api_key: Option<String>) -> DomainResult<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(5))
            .user_agent("omnara-agent/1.0")
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        Ok(Self {
            client,
            ssrf,
            exa_api_key,
        })
    }
}

#[async_trait]
impl WebAccessPort for HttpWebAccessAdapter {
    async fn web_search(
        &self,
        query: &str,
        num_results: usize,
        _recency: Option<&str>,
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
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let mut hits = Vec::new();
        if let Some(arr) = val.get("results").and_then(serde_json::Value::as_array) {
            for r in arr {
                hits.push(WebSearchHit {
                    title: r.get("title").and_then(serde_json::Value::as_str).unwrap_or("").to_owned(),
                    url: r.get("url").and_then(serde_json::Value::as_str).unwrap_or("").to_owned(),
                    snippet: r.get("text").and_then(serde_json::Value::as_str).unwrap_or("").to_owned(),
                });
            }
        }
        Ok(hits)
    }

    async fn web_fetch(
        &self,
        url: &str,
        _format: &str,
        timeout_seconds: u64,
    ) -> DomainResult<WebFetchResult> {
        self.ssrf.validate_endpoint_url(url, "web_fetch")?;
        let resp = self
            .client
            .get(url)
            .timeout(Duration::from_secs(timeout_seconds.clamp(1, 120)))
            .send()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("text/plain")
            .to_owned();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?;
        if bytes.len() > MAX_FETCH_BYTES {
            return Err(DomainError::new(
                ErrorCode::RequestTooLarge,
                "web_fetch_response_too_large: exceeds 5 MiB limit",
            ));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let (title, extracted) = if ct.contains("html") {
            extract_html_text(&text)
        } else {
            (None, text)
        };
        let truncated = extracted.chars().count() > MAX_EXTRACTED_CHARS;
        let content: String = extracted.chars().take(MAX_EXTRACTED_CHARS).collect();
        Ok(WebFetchResult {
            url: url.to_owned(),
            title,
            content_type: ct,
            content,
            truncated,
        })
    }
}

fn extract_html_text(html: &str) -> (Option<String>, String) {
    let title = Regex::new(r"(?is)<title[^>]*>(.*?)</title>")
        .ok()
        .and_then(|re| re.captures(html))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_owned());
    let mut no_scripts = html.to_owned();
    for pat in [
        r"(?is)<script[^>]*>.*?</script>",
        r"(?is)<style[^>]*>.*?</style>",
        r"(?is)<noscript[^>]*>.*?</noscript>",
        r"(?is)<svg[^>]*>.*?</svg>",
    ] {
        if let Ok(re) = Regex::new(pat) {
            no_scripts = re.replace_all(&no_scripts, " ").into_owned();
        }
    }
    let plain = Regex::new(r"(?s)<[^>]+>")
        .map(|re| re.replace_all(&no_scripts, " ").into_owned())
        .unwrap_or(no_scripts);
    let collapsed = Regex::new(r"\s+")
        .map(|re| re.replace_all(&plain, " ").trim().to_owned())
        .unwrap_or(plain);
    (title, collapsed)
}
