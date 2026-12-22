use crate::error::{DomainError, DomainResult};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

/// Longest-prefix 3-class SSRF IP classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    Public,
    Private,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistEntry {
    /// Private addresses that may be dialed. Port 0 means any port.
    Network { network: IpNet, port: u16 },
    /// A hostname that may be used with plain HTTP on this port only. It
    /// grants no address: each one it resolves to must match a `Network`.
    PlainHttpHost { host: String, port: u16 },
}

impl AllowlistEntry {
    fn parse_plain_http_host(item: &str) -> DomainResult<Self> {
        let invalid = || {
            DomainError::validation(format!(
                "invalid plain HTTP host '{item}': expected http://hostname:port"
            ))
        };
        let url = Url::parse(item).map_err(|_| invalid())?;
        match (url.host(), url.port_or_known_default()) {
            (Some(url::Host::Domain(host)), Some(port))
                if url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.username().is_empty()
                    && url.password().is_none() =>
            {
                Ok(Self::PlainHttpHost {
                    host: host.to_owned(),
                    port,
                })
            }
            _ => Err(invalid()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsrfPolicy {
    pub allowlist: Vec<AllowlistEntry>,
    pub allow_loopback: bool,
}

/// Canonicalize IPv4-in-IPv6 (`::ffff:0:0/96`) and NAT64 well-known prefix (`64:ff9b::/96`) to IPv4.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let seg = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let octets = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            IpAddr::V6(v6)
        }
    }
}

/// Classify an IP address into Public, Private, or Never (IMDS/link-local/etc. always blocked).
pub fn classify_ip(raw_ip: IpAddr) -> IpClass {
    let ip = canonicalize_ip(raw_ip);
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let octets = ip.octets();
    // Never-allow list (cloud IMDS, link-local, Azure WireServer, Alibaba IMDS)
    if (octets[0] == 169 && octets[1] == 254)
        || octets == [100, 100, 100, 200]
        || octets == [168, 63, 129, 16]
    {
        return IpClass::Never;
    }
    // Private / reserved ranges
    if octets[0] == 0
        || octets[0] == 10
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64) // 100.64.0.0/10
        || octets[0] == 127
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || octets[0] >= 224
    {
        return IpClass::Private;
    }
    IpClass::Public
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    // Like 127.0.0.1. `localhost` usually resolves to both.
    if ip == Ipv6Addr::LOCALHOST {
        return IpClass::Private;
    }
    let seg = ip.segments();
    // Never-allow IPv6 ranges (link-local fe80::/10, AWS/GCP/Oracle IMDS v6, Teredo, 6to4, NAT64 local)
    if (seg[0] & 0xffc0) == 0xfe80
        || ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        || ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023)
        || ip == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        || ip == Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        || (seg[0] == 0x2001 && seg[1] == 0x0000) // Teredo
        || seg[0] == 0x2002 // 6to4
        || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0)
    {
        return IpClass::Never;
    }
    // Global unicast 2000::/3 excluding reserved documentation/benchmark ranges
    let is_global_unicast = (seg[0] & 0xe000) == 0x2000;
    let is_reserved_in_global = (seg[0] == 0x2001 && seg[1] < 0x0200)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000);
    if is_global_unicast && !is_reserved_in_global {
        IpClass::Public
    } else {
        IpClass::Private
    }
}

impl SsrfPolicy {
    pub fn parse_allowlist(raw: &str, allow_loopback: bool) -> DomainResult<Self> {
        let mut entries = Vec::new();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if item.contains('%') {
                return Err(DomainError::validation(
                    "SSRF allowlist entries must not contain IPv6 zone IDs",
                ));
            }
            if item.starts_with("http://") {
                entries.push(AllowlistEntry::parse_plain_http_host(item)?);
                continue;
            }
            let (addr_part, port) = split_optional_port(item)?;
            let network: IpNet = if addr_part.contains('/') {
                addr_part
                    .parse()
                    .map_err(|e| DomainError::validation(format!("invalid CIDR '{item}': {e}")))?
            } else {
                let ip: IpAddr = addr_part
                    .parse()
                    .map_err(|e| DomainError::validation(format!("invalid IP '{item}': {e}")))?;
                match ip {
                    IpAddr::V4(v4) => IpNet::V4(
                        Ipv4Net::new(v4, 32).map_err(|e| DomainError::validation(e.to_string()))?,
                    ),
                    IpAddr::V6(v6) => IpNet::V6(
                        Ipv6Net::new(v6, 128)
                            .map_err(|e| DomainError::validation(e.to_string()))?,
                    ),
                }
            };
            if classify_ip(network.addr()) == IpClass::Never {
                return Err(DomainError::validation(format!(
                    "SSRF allowlist cannot include never-allowed range '{item}'"
                )));
            }
            entries.push(AllowlistEntry::Network { network, port });
        }
        Ok(Self {
            allowlist: entries,
            allow_loopback,
        })
    }

    pub fn is_ip_allowed(&self, raw_ip: IpAddr, port: u16) -> bool {
        let ip = canonicalize_ip(raw_ip);
        match classify_ip(ip) {
            IpClass::Never => false,
            IpClass::Public => true,
            IpClass::Private => {
                if self.allow_loopback && ip.is_loopback() {
                    return true;
                }
                self.allowlist.iter().any(|e| {
                    matches!(e, AllowlistEntry::Network { network, port: allowed }
                        if network.contains(&ip) && (*allowed == 0 || *allowed == port))
                })
            }
        }
    }

    fn allows_plain_http(&self, host: &str, port: u16) -> bool {
        self.allowlist.iter().any(|e| {
            matches!(e, AllowlistEntry::PlainHttpHost { host: allowed, port: allowed_port }
                if allowed.eq_ignore_ascii_case(host) && *allowed_port == port)
        })
    }

    /// Dial-time check of an address that `host` resolved to. A host that may
    /// use plain HTTP must stay inside the private network.
    pub fn is_resolved_ip_allowed(&self, host: &str, raw_ip: IpAddr, port: u16) -> bool {
        self.is_ip_allowed(raw_ip, port)
            && !(self.allows_plain_http(host, port) && classify_ip(raw_ip) == IpClass::Public)
    }

    /// Checks whether `raw_ip` is permitted by this SSRF policy for any port (matching only
    /// un-scoped allowlist entries with `e.port == 0`; port-scoped entries like `10.0.1.5:11434`
    /// are NOT bypassed during port-agnostic DNS resolution).
    pub fn is_ip_allowed_any_port(&self, raw_ip: IpAddr) -> bool {
        let ip = canonicalize_ip(raw_ip);
        match classify_ip(ip) {
            IpClass::Never => false,
            IpClass::Public => true,
            IpClass::Private => {
                if self.allow_loopback && ip.is_loopback() {
                    return true;
                }
                self.allowlist.iter().any(|e| {
                    matches!(e, AllowlistEntry::Network { network, port: 0 } if network.contains(&ip))
                })
            }
        }
    }

    /// Returns true if any allowlist entry applies to a specific port only.
    pub fn has_port_scoped_allowlist_entries(&self) -> bool {
        self.allowlist
            .iter()
            .any(|e| !matches!(e, AllowlistEntry::Network { port: 0, .. }))
    }

    /// Validate customer-provided outbound endpoint URLs (webhooks, OTel exporters, MCP, models).
    pub fn validate_endpoint_url(&self, raw: &str, label: &str) -> DomainResult<Url> {
        if raw.len() > 2048 {
            return Err(DomainError::validation(format!(
                "{label} URL exceeds 2048 bytes"
            )));
        }
        let parsed = Url::parse(raw)
            .map_err(|e| DomainError::validation(format!("invalid {label} URL: {e}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(DomainError::validation(format!(
                "{label} URL must not contain userinfo credentials"
            )));
        }
        if parsed.fragment().is_some() {
            return Err(DomainError::validation(format!(
                "{label} URL must not contain a fragment"
            )));
        }
        let Some(host) = parsed.host_str() else {
            return Err(DomainError::validation(format!(
                "{label} URL must contain a host"
            )));
        };
        let port = parsed.port_or_known_default().unwrap_or(0);
        if port == 0 {
            return Err(DomainError::validation(format!(
                "{label} URL has unsupported scheme '{}'",
                parsed.scheme()
            )));
        }
        match parsed.scheme() {
            "https" => {}
            "http" => {
                let is_local = self.allows_plain_http(host, port)
                    || host.eq_ignore_ascii_case("localhost")
                    || host
                        .trim_matches(|c| c == '[' || c == ']')
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| {
                            self.is_ip_allowed(ip, port) && classify_ip(ip) == IpClass::Private
                        });
                if !(is_local && (self.allow_loopback || !self.allowlist.is_empty())) {
                    return Err(DomainError::validation(format!(
                        "{label} URL must use https unless allowlisted for local/private HTTP"
                    )));
                }
            }
            other => {
                return Err(DomainError::validation(format!(
                    "{label} URL scheme '{other}' is not allowed"
                )));
            }
        }
        if let Ok(ip) = host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            && !self.is_ip_allowed(ip, port)
        {
            return Err(DomainError::validation(format!(
                "{label} URL target IP {ip} is blocked by SSRF policy"
            )));
        }
        if host.eq_ignore_ascii_case("localhost") && !self.allow_loopback {
            return Err(DomainError::validation(format!(
                "{label} URL cannot target localhost"
            )));
        }
        Ok(parsed)
    }
}

fn split_optional_port(s: &str) -> DomainResult<(&str, u16)> {
    if let Some(rest) = s.strip_prefix('[')
        && let Some((addr, after)) = rest.split_once(']')
    {
        if let Some(port_str) = after.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| DomainError::validation(format!("invalid port in '{s}'")))?;
            return Ok((addr, port));
        }
        return Ok((addr, 0));
    }
    // IPv4 or CIDR with single colon for port
    if s.matches(':').count() == 1
        && let Some((addr, port_str)) = s.split_once(':')
    {
        let port: u16 = port_str
            .parse()
            .map_err(|_| DomainError::validation(format!("invalid port in '{s}'")))?;
        return Ok((addr, port));
    }
    Ok((s, 0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn imds_is_always_blocked_even_if_in_allowlist() {
        assert!(SsrfPolicy::parse_allowlist("169.254.169.254/32", true).is_err());
        let policy = SsrfPolicy {
            allowlist: vec![],
            allow_loopback: true,
        };
        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80));
        assert!(!policy.is_ip_allowed_any_port(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        // IPv4-mapped IPv6 IMDS
        let mapped: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        assert!(!policy.is_ip_allowed(mapped, 80));
        assert!(!policy.is_ip_allowed_any_port(mapped));
        // NAT64 IMDS
        let nat64: IpAddr = "64:ff9b::169.254.169.254".parse().unwrap();
        assert!(!policy.is_ip_allowed(nat64, 80));
        assert!(!policy.is_ip_allowed_any_port(nat64));
        // Public IP allowed
        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443));
        assert!(policy.is_ip_allowed_any_port(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        // Loopback allowed when allow_loopback=true
        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), 11434));
        for (ip, allowed) in [("::1", true), ("::", false), ("::2", false)] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(policy.is_ip_allowed(ip, 11434), allowed, "{ip}");
            let strict = SsrfPolicy::parse_allowlist("", false).unwrap();
            assert!(!strict.is_ip_allowed(ip, 11434), "{ip}");
        }
        assert!(policy.is_ip_allowed_any_port(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn port_scoped_allowlist_works_with_any_port_resolver_and_url_port_check() {
        let policy = SsrfPolicy::parse_allowlist("10.0.1.5:11434", false).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));

        assert!(policy.has_port_scoped_allowlist_entries());
        // Port-scoped allowlist entries must NOT be matched by port-agnostic resolution checks.
        assert!(!policy.is_ip_allowed_any_port(ip));
        assert!(policy.is_ip_allowed(ip, 11434));
        assert!(!policy.is_ip_allowed(ip, 8080));
        assert!(!policy.is_ip_allowed_any_port(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 6))));

        assert!(
            policy
                .validate_endpoint_url("http://10.0.1.5:11434/api/chat", "model_provider")
                .is_ok()
        );
        assert!(
            policy
                .validate_endpoint_url("http://10.0.1.5:8080/api/chat", "model_provider")
                .is_err()
        );

        let unscoped = SsrfPolicy::parse_allowlist("10.0.1.5", false).unwrap();
        assert!(!unscoped.has_port_scoped_allowlist_entries());
        assert!(unscoped.is_ip_allowed_any_port(ip));
    }

    #[test]
    fn plain_http_needs_the_exact_listed_host_and_port() {
        let policy =
            SsrfPolicy::parse_allowlist("http://Model.Internal:11434, 10.0.1.0/24:11434", false)
                .unwrap();
        assert!(policy.has_port_scoped_allowlist_entries());
        let validate = |url: &str| policy.validate_endpoint_url(url, "model_provider");
        assert!(validate("http://model.internal:11434/api/chat").is_ok());
        assert!(validate("http://MODEL.internal:11434").is_ok());
        for other in [
            "http://model.internal/",
            "http://model.internal:8080/",
            "http://other.internal:11434/",
            "http://model.internal.example.com:11434/",
        ] {
            assert!(validate(other).is_err(), "{other}");
        }
        // Listing CIDRs alone never enabled plain HTTP by name.
        let cidr = SsrfPolicy::parse_allowlist("10.0.1.0/24", false).unwrap();
        assert!(
            cidr.validate_endpoint_url("http://model.internal:11434", "model_provider")
                .is_err()
        );

        // The name grants no address, and must not lead to the internet.
        let resolved = |host: &str, ip: &str, port| {
            policy.is_resolved_ip_allowed(host, ip.parse().unwrap(), port)
        };
        assert!(resolved("model.internal", "10.0.1.5", 11434));
        assert!(!resolved("model.internal", "10.0.2.5", 11434));
        assert!(!resolved("model.internal", "1.1.1.1", 11434));
        assert!(!resolved("model.internal", "169.254.169.254", 11434));
        assert!(resolved("model.internal", "1.1.1.1", 443));
        assert!(resolved("other.example", "1.1.1.1", 11434));

        let default_port = SsrfPolicy::parse_allowlist("http://model.internal", false).unwrap();
        assert!(
            default_port
                .validate_endpoint_url("http://model.internal:80/v1", "model_provider")
                .is_ok()
        );
        for bad in [
            "http://10.0.1.5:11434",
            "http://[fd12::1]:11434",
            "http://user@model.internal",
            "http://model.internal/path",
            "http://model.internal?x=1",
            "http://",
            "https://model.internal",
            "model.internal:11434",
        ] {
            assert!(SsrfPolicy::parse_allowlist(bad, false).is_err(), "{bad}");
        }
    }
}
