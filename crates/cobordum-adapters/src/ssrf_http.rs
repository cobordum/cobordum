//! Dial-time DNS-pinning SSRF-validating `reqwest` client builder.
//!
//! Eliminates DNS rebinding TOCTOU by validating EVERY resolved IP address inside a custom
//! `reqwest::dns::Resolve` immediately before TCP connect, disables environment HTTP proxies
//! (`.no_proxy()`), and enforces hard streaming response size limits so malicious upstreams
//! cannot OOM control-plane pods.

use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::ssrf::SsrfPolicy;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::io;
use std::net::{IpAddr, SocketAddr};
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
                if !policy.is_ip_allowed_any_port(addr.ip()) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF policy blocked resolved IP {} for host '{}'",
                            addr.ip(),
                            host
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                safe_addrs.push(addr);
            }
            if safe_addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Addrs = Box::new(safe_addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Port-aware dial-time DNS resolver enforcing `SsrfPolicy::is_ip_allowed(ip, target_port)`.
/// Enables port-scoped allowlists (e.g. `10.0.1.5:11434`) to work cleanly via hostname while
/// strictly blocking all other ports (e.g. `10.0.1.5:8080`).
#[derive(Debug, Clone)]
pub struct PortScopedSsrfResolver {
    policy: SsrfPolicy,
    target_port: u16,
}

impl PortScopedSsrfResolver {
    pub fn new(policy: SsrfPolicy, target_port: u16) -> Self {
        Self {
            policy,
            target_port,
        }
    }
}

impl Resolve for PortScopedSsrfResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy.clone();
        let target_port = self.target_port;
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), target_port))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut safe_addrs: Vec<SocketAddr> = Vec::new();
            for addr in resolved {
                if !policy.is_resolved_ip_allowed(&host, addr.ip(), target_port) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF policy blocked resolved IP {}:{} for host '{}'",
                            addr.ip(),
                            target_port,
                            host
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                safe_addrs.push(addr);
            }
            if safe_addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Addrs = Box::new(safe_addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Builds an SSRF-hardened `reqwest::Client` that:
/// 1. Disables environment HTTP/HTTPS proxies (`.no_proxy()`) so `HTTP_PROXY`/`HTTPS_PROXY`
///    cannot bypass `SsrfValidatingResolver`.
/// 2. Validates every DNS-resolved IP at dial time (prevents DNS rebinding & `.nip.io` bypasses).
/// 3. Disables automatic HTTP redirects (redirect targets cannot bypass SSRF checks).
/// 4. Enforces connect & request timeouts.
pub fn build_ssrf_safe_client(
    policy: SsrfPolicy,
    timeout: Duration,
    user_agent: &str,
) -> DomainResult<reqwest::Client> {
    build_client_with_read_timeout(policy, timeout, None, user_agent)
}

pub(crate) fn build_client_with_read_timeout(
    policy: SsrfPolicy,
    timeout: Duration,
    read_timeout: Option<Duration>,
    user_agent: &str,
) -> DomainResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(SsrfValidatingResolver::new(policy)))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .user_agent(user_agent);
    if let Some(duration) = read_timeout {
        builder = builder.read_timeout(duration);
    }
    builder
        .build()
        .map_err(|e| DomainError::internal(format!("SSRF-safe HTTP client init failed: {e}")))
}

/// A client whose every request goes to one Unix socket.
#[cfg(unix)]
pub(crate) fn build_unix_socket_client(
    path: &str,
    timeout: Duration,
    user_agent: &str,
) -> DomainResult<reqwest::Client> {
    reqwest::Client::builder()
        .unix_socket(path)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent(user_agent)
        .build()
        .map_err(|e| DomainError::internal(format!("Unix socket client init failed: {e}")))
}

#[cfg(not(unix))]
pub(crate) fn build_unix_socket_client(
    _path: &str,
    _timeout: Duration,
    _user_agent: &str,
) -> DomainResult<reqwest::Client> {
    Err(DomainError::validation(
        "COBORDUM_DOCKER_SOCKET is not supported on this platform",
    ))
}

/// Builds a port-aware SSRF-hardened `reqwest::Client` scoped to `url`'s target port so
/// port-scoped allowlists (e.g. `10.0.1.5:11434`) work cleanly via hostname while strictly
/// blocking any other port (e.g. `10.0.1.5:8080`).
pub fn build_ssrf_safe_client_for_url(
    policy: &SsrfPolicy,
    url: &url::Url,
    timeout: Duration,
) -> DomainResult<reqwest::Client> {
    build_ssrf_safe_client_for_url_with_ua(policy, url, timeout, "cobordum/1.0")
}

pub fn build_ssrf_safe_client_for_url_with_ua(
    policy: &SsrfPolicy,
    url: &url::Url,
    timeout: Duration,
    user_agent: &str,
) -> DomainResult<reqwest::Client> {
    build_scoped_client(policy, url, timeout, None, user_agent)
}

/// A model stream has a separate inactivity deadline. Reuse all egress
/// checks of the port-scoped client when overriding the read deadline.
pub(crate) fn build_scoped_client(
    policy: &SsrfPolicy,
    url: &url::Url,
    timeout: Duration,
    read_timeout: Option<Duration>,
    user_agent: &str,
) -> DomainResult<reqwest::Client> {
    let target_port = url.port_or_known_default().unwrap_or(0);
    if target_port == 0 {
        return Err(DomainError::validation(format!(
            "unsupported URL scheme '{}' for SSRF-safe client",
            url.scheme()
        )));
    }
    if let Some(host) = url.host_str()
        && let Ok(ip) = host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
        && !policy.is_ip_allowed(ip, target_port)
    {
        return Err(DomainError::validation(format!(
            "target IP {ip}:{target_port} is blocked by SSRF policy"
        )));
    }
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(PortScopedSsrfResolver::new(
            policy.clone(),
            target_port,
        )))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .user_agent(user_agent);
    if let Some(duration) = read_timeout {
        builder = builder.read_timeout(duration);
    }
    builder.build().map_err(|e| {
        DomainError::internal(format!("port-scoped SSRF HTTP client init failed: {e}"))
    })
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[tokio::test]
    async fn localhost_follows_the_loopback_setting_with_both_address_families() {
        for allowed in [true, false] {
            let policy = SsrfPolicy::parse_allowlist("", allowed).unwrap();
            let name = || Name::from_str("localhost").unwrap();
            let scoped = PortScopedSsrfResolver::new(policy.clone(), 11434);
            assert_eq!(scoped.resolve(name()).await.is_ok(), allowed);
            let any = SsrfValidatingResolver::new(policy);
            assert_eq!(any.resolve(name()).await.is_ok(), allowed);
        }
    }

    #[tokio::test]
    async fn port_agnostic_resolver_only_allows_unscoped_entries_and_blocks_port_scoped_bypass() {
        // Unscoped allowlist entry (port == 0) is allowed by SsrfValidatingResolver
        let unscoped = SsrfPolicy::parse_allowlist("127.0.0.1", false).unwrap();
        let resolver = SsrfValidatingResolver::new(unscoped);
        let addrs: Vec<SocketAddr> = resolver
            .resolve(Name::from_str("127.0.0.1").unwrap())
            .await
            .unwrap()
            .collect();
        assert!(!addrs.is_empty());

        // Port-scoped entry (127.0.0.1:11434) MUST NOT be bypassed by port-agnostic resolver
        let port_scoped = SsrfPolicy::parse_allowlist("127.0.0.1:11434", false).unwrap();
        assert!(port_scoped.has_port_scoped_allowlist_entries());
        let agnostic = SsrfValidatingResolver::new(port_scoped.clone());
        assert!(
            agnostic
                .resolve(Name::from_str("127.0.0.1").unwrap())
                .await
                .is_err()
        );

        // Port-aware resolver allows 11434 and strictly blocks 8080!
        let allowed_port = PortScopedSsrfResolver::new(port_scoped.clone(), 11434);
        assert!(
            allowed_port
                .resolve(Name::from_str("127.0.0.1").unwrap())
                .await
                .is_ok()
        );
        let blocked_port = PortScopedSsrfResolver::new(port_scoped, 8080);
        assert!(
            blocked_port
                .resolve(Name::from_str("127.0.0.1").unwrap())
                .await
                .is_err()
        );

        // Strict policy without loopback or allowlist must reject 127.0.0.1
        let deny_resolver = SsrfValidatingResolver::new(SsrfPolicy::default());
        assert!(
            deny_resolver
                .resolve(Name::from_str("127.0.0.1").unwrap())
                .await
                .is_err()
        );

        // Never-allowed IMDS must always be rejected even if allow_loopback is true
        let imds_resolver = SsrfValidatingResolver::new(SsrfPolicy {
            allowlist: vec![],
            allow_loopback: true,
        });
        assert!(
            imds_resolver
                .resolve(Name::from_str("169.254.169.254").unwrap())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_plain_http_host_is_still_checked_at_dial_time() {
        let name = || Name::from_str("localhost").unwrap();
        let policy = SsrfPolicy::parse_allowlist("http://localhost:11434", false).unwrap();
        let resolver = PortScopedSsrfResolver::new(policy, 11434);
        let error = resolver.resolve(name()).await.err().unwrap();
        assert!(error.to_string().contains("SSRF policy blocked"), "{error}");
    }

    #[test]
    fn builds_no_proxy_and_port_scoped_clients() {
        let client = build_ssrf_safe_client(
            SsrfPolicy::default(),
            Duration::from_secs(5),
            "cobordum-test/1.0",
        );
        assert!(client.is_ok());

        let policy = SsrfPolicy::parse_allowlist("10.0.1.5:11434", false).unwrap();
        let ok_url = url::Url::parse("http://10.0.1.5:11434/api/chat").unwrap();
        assert!(build_ssrf_safe_client_for_url(&policy, &ok_url, Duration::from_secs(5)).is_ok());
        let bad_url = url::Url::parse("http://10.0.1.5:8080/api/chat").unwrap();
        assert!(build_ssrf_safe_client_for_url(&policy, &bad_url, Duration::from_secs(5)).is_err());
    }
}
