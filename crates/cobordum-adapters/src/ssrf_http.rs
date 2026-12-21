//! Dial-time DNS-pinning SSRF-validating `reqwest` client builder.
//!
//! Eliminates DNS rebinding TOCTOU by validating EVERY resolved IP address inside a custom
//! `reqwest::dns::Resolve` immediately before TCP connect, and enforces hard streaming response
//! size limits so malicious upstreams cannot OOM control-plane pods.

use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SsrfValidatingResolver {
    policy: SsrfPolicy,
}

impl SsrfValidatingResolver {
    pub fn new(policy: SsrfPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SsrfValidatingResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy.clone();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut safe_addrs: Vec<SocketAddr> = Vec::new();
            for addr in resolved {
                if !policy.is_ip_allowed(addr.ip(), addr.port()) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF policy blocked resolved IP {} for host '{}'",
                            addr.ip(),
                            host
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                safe_addrs.push(addr);
            }
            if safe_addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Addrs = Box::new(safe_addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Builds an SSRF-hardened `reqwest::Client` that:
/// 1. Validates every DNS-resolved IP at dial time (prevents DNS rebinding & `.nip.io` bypasses).
/// 2. Disables automatic HTTP redirects (redirect targets cannot bypass SSRF checks).
/// 3. Enforces connect & request timeouts.
pub fn build_ssrf_safe_client(
    policy: SsrfPolicy,
    timeout: Duration,
    user_agent: &str,
) -> DomainResult<reqwest::Client> {
    reqwest::Client::builder()
        .dns_resolver(Arc::new(SsrfValidatingResolver::new(policy)))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .user_agent(user_agent)
        .build()
        .map_err(|e| DomainError::internal(format!("SSRF-safe HTTP client init failed: {e}")))
}

/// Reads an HTTP response body incrementally up to `max_bytes`, aborting early if exceeded.
pub async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> DomainResult<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len as usize > max_bytes
    {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("upstream response exceeds {max_bytes} byte cap"),
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DomainError::new(ErrorCode::UpstreamUnavailable, e.to_string()))?
    {
        if buf.len() + chunk.len() > max_bytes {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("upstream response exceeded {max_bytes} byte cap while streaming"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
