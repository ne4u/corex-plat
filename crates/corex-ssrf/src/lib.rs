//! SSRF protection — validates upstream URLs and connect-time DNS answers.
//!
//! Blocks loopback, link-local (cloud metadata 169.254.169.254), multicast,
//! reserved, and unspecified addresses. Private/RFC1918 ranges are ALLOWED by
//! default (internal upstreams are the norm); set `MCP_SSRF_BLOCK_PRIVATE=true`
//! for strict mode. IPv4-mapped IPv6 addresses are normalized before checks.
//!
//! In addition to URL validation, [`SsrfResolver`] can be installed on a
//! reqwest client. That makes the same policy apply to the concrete addresses
//! used for connect(), closing the DNS-rebinding/TOCTOU gap between a
//! validation-time lookup and connection establishment.

use std::net::IpAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// SSRF policy state (allowlists + flags).
///
/// The state is held behind an `Arc` so `is_url_safe` can clone the pointer
/// instead of deep-copying the allowlist vectors on every call.
#[derive(Clone)]
pub struct SsrfPolicy {
    inner: Arc<RwLock<Arc<SsrfState>>>,
}

#[derive(Clone)]
struct SsrfState {
    enabled: bool,
    block_private: bool,
    allowed_ips: Vec<IpAddr>,
    allowed_hosts: Vec<String>,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(SsrfState {
                enabled: env_flag("MCP_SSRF_PROTECTION", true),
                block_private: env_flag("MCP_SSRF_BLOCK_PRIVATE", false),
                allowed_ips: Vec::new(),
                allowed_hosts: Vec::new(),
            }))),
        }
    }
}

fn env_flag(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(v.to_lowercase().as_str(), "true" | "1" | "yes"),
        Err(_) => default,
    }
}

impl SsrfPolicy {
    /// MCP gateway defaults: `MCP_SSRF_PROTECTION`, `MCP_SSRF_BLOCK_PRIVATE`,
    /// `MCP_UPSTREAM_ALLOWLIST`.
    pub fn from_env() -> Self {
        Self::from_env_vars(
            "MCP_SSRF_PROTECTION",
            "MCP_SSRF_BLOCK_PRIVATE",
            "MCP_UPSTREAM_ALLOWLIST",
        )
    }

    /// Build a policy from caller-chosen environment variable names so other
    /// binaries (the policy agent) can keep their own namespace.
    pub fn from_env_vars(protection: &str, block_private: &str, allowlist: &str) -> Self {
        let mut state = SsrfState {
            enabled: env_flag(protection, true),
            block_private: env_flag(block_private, false),
            allowed_ips: Vec::new(),
            allowed_hosts: Vec::new(),
        };
        // Parse <allowlist>=ip,host,...
        if let Ok(env) = std::env::var(allowlist) {
            for entry in env.split(',') {
                let entry = entry.trim().trim_matches(['[', ']']).to_lowercase();
                if entry.is_empty() {
                    continue;
                }
                if let Ok(ip) = entry.parse::<IpAddr>() {
                    state.allowed_ips.push(normalize_ip(ip));
                } else {
                    state.allowed_hosts.push(entry);
                }
            }
        }
        Self {
            inner: Arc::new(RwLock::new(Arc::new(state))),
        }
    }

    /// Validate a URL. Returns `(safe, reason)`.
    ///
    /// This is a pre-flight check. HTTP clients must also use [`SsrfResolver`]
    /// so DNS rebinding cannot replace the addresses after validation.
    pub async fn is_url_safe(&self, url: &str) -> (bool, String) {
        let state: Arc<SsrfState> = self.inner.read().clone();

        if !state.enabled {
            return (true, "SSRF protection disabled".into());
        }

        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(e) => return (false, format!("Invalid URL: {e}")),
        };

        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return (false, format!("Blocked scheme: {scheme}"));
        }

        let host = match parsed.host() {
            Some(h) => h,
            None => return (false, "No hostname in URL".into()),
        };

        match host {
            Host::Ipv4(ip) => self.check_literal_ip(IpAddr::V4(ip), &state),
            Host::Ipv6(ip) => self.check_literal_ip(IpAddr::V6(ip), &state),
            Host::Domain(domain) => {
                let host = domain.trim_end_matches('.').to_lowercase();
                if state.allowed_hosts.contains(&host) {
                    return (true, String::new());
                }
                let host_clone = host.clone();
                let resolved = tokio::task::spawn_blocking(move || resolve_hostname(&host_clone))
                    .await
                    .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
                let ips = match resolved {
                    Ok(ips) if !ips.is_empty() => ips,
                    Ok(_) => {
                        return (false, format!("Hostname {host} resolved to no addresses"));
                    }
                    Err(e) => {
                        return (false, format!("Hostname {host} failed to resolve: {e}"));
                    }
                };
                for ip in ips {
                    if is_blocked_ip(ip, state.block_private, &state.allowed_ips) {
                        return (
                            false,
                            format!("Hostname {host} resolves to blocked IP: {ip}"),
                        );
                    }
                }
                (true, String::new())
            }
        }
    }

    fn check_literal_ip(&self, ip: IpAddr, state: &SsrfState) -> (bool, String) {
        let normalized = normalize_ip(ip);
        if is_blocked_ip(normalized, state.block_private, &state.allowed_ips) {
            (false, format!("Blocked IP: {normalized}"))
        } else {
            (true, String::new())
        }
    }

    /// True when SSRF enforcement is enabled.
    pub fn enabled(&self) -> bool {
        self.inner.read().enabled
    }

    /// True when the hostname is explicitly allowlisted by the administrator.
    pub fn is_allowed_host(&self, host: &str) -> bool {
        let host = host
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_lowercase();
        self.inner.read().allowed_hosts.contains(&host)
    }

    /// True when a concretely resolved IP must not be used for connect().
    pub fn is_blocked_resolved_ip(&self, ip: IpAddr) -> bool {
        let state = self.inner.read().clone();
        is_blocked_ip(ip, state.block_private, &state.allowed_ips)
    }
}

fn resolve_hostname(hostname: &str) -> std::io::Result<Vec<IpAddr>> {
    use std::net::ToSocketAddrs;
    (hostname, 0u16)
        .to_socket_addrs()
        .map(|addrs| addrs.map(|a| normalize_ip(a.ip())).collect())
}

/// Normalize IPv4-in-IPv6 forms so IPv4 deny rules apply uniformly.
/// Besides standard mapped addresses (`::ffff:a.b.c.d`), include deprecated
/// compatible addresses (`::a.b.c.d`); otherwise `::127.0.0.1` would bypass
/// the IPv4 loopback rule while reaching the same stack on dual-stack hosts.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return IpAddr::V6(v6);
            }
            let s = v6.segments();
            if s[..5].iter().all(|v| *v == 0) && (s[5] == 0xffff || s[5] == 0) {
                return IpAddr::V4(std::net::Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                ));
            }
            IpAddr::V6(v6)
        }
        other => other,
    }
}

fn is_blocked_ip(ip: IpAddr, block_private: bool, allowed_ips: &[IpAddr]) -> bool {
    let ip = normalize_ip(ip);
    if allowed_ips.contains(&ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            if block_private && v4.is_private() {
                return true;
            }
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || is_ipv4_reserved(v4)
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds the destination
            // IPv4 address in the low 32 bits. Apply the IPv4 policy to that
            // embedded address instead of treating the outer IPv6 address as
            // an ordinary public destination.
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|part| *part == 0) {
                let embedded = std::net::Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                );
                return is_blocked_ip(IpAddr::V4(embedded), block_private, allowed_ips);
            }
            // Transition/documentation/discard prefixes are never legitimate
            // upstream MCP endpoints and are common IPv4-in-IPv6 bypasses.
            let transition_or_nonroutable = s[0] == 0x2002 // 6to4 embeds IPv4
                || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard-only 100::/64
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001); // local-use NAT64
            if transition_or_nonroutable {
                return true;
            }
            if block_private && is_ipv6_ula(v6) {
                return true;
            }
            v6.is_loopback() || is_ipv6_link_local(v6) || v6.is_multicast() || v6.is_unspecified()
        }
    }
}

/// IPv4 reserved = 240.0.0.0/4 (matches Python `ipaddress.is_reserved`).
fn is_ipv4_reserved(v4: std::net::Ipv4Addr) -> bool {
    v4.octets()[0] >= 240
}

/// IPv6 unique-local fc00::/7 (private equivalent).
fn is_ipv6_ula(v6: std::net::Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xfe00) == 0xfc00
}

/// IPv6 link-local: fe80::/10. std doesn't expose this directly.
fn is_ipv6_link_local(v6: std::net::Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xffc0) == 0xfe80
}

/// Reqwest DNS resolver that filters connect-time addresses with `SsrfPolicy`.
///
/// If every resolved address is blocked, resolution fails closed. Hostname
/// allowlists bypass only the validation-time lookup; they do not disable
/// connect-time IP filtering. Administrator exceptions for loopback or other
/// normally blocked destinations must name the concrete IP in
/// `MCP_UPSTREAM_ALLOWLIST` so DNS rebinding cannot expand the exception.
#[derive(Clone)]
pub struct SsrfResolver {
    policy: SsrfPolicy,
}

impl SsrfResolver {
    pub fn new(policy: SsrfPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SsrfResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();

            if !policy.enabled() {
                return Ok(Box::new(resolved.into_iter()) as Addrs);
            }

            let mut saw_blocked = false;
            let filtered: Vec<std::net::SocketAddr> = resolved
                .into_iter()
                .filter(|addr| {
                    let blocked = policy.is_blocked_resolved_ip(addr.ip());
                    saw_blocked |= blocked;
                    !blocked
                })
                .collect();
            if filtered.is_empty() {
                let detail = if saw_blocked {
                    format!("{} resolves only to blocked addresses", host)
                } else {
                    format!("{} resolved to no usable addresses", host)
                };
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    detail,
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(filtered.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> SsrfPolicy {
        SsrfPolicy {
            inner: Arc::new(RwLock::new(Arc::new(SsrfState {
                enabled: true,
                block_private: false,
                allowed_ips: Vec::new(),
                allowed_hosts: Vec::new(),
            }))),
        }
    }

    #[tokio::test]
    async fn loopback_blocked() {
        let p = policy();
        let (safe, _) = p.is_url_safe("http://127.0.0.1/mcp").await;
        assert!(!safe, "loopback must be blocked");
        let (safe, _) = p.is_url_safe("http://localhost/mcp").await;
        assert!(!safe, "localhost resolves to loopback");
    }

    #[tokio::test]
    async fn ipv6_loopback_blocked() {
        let p = policy();
        let (safe, reason) = p.is_url_safe("http://[::1]/mcp").await;
        assert!(!safe, "IPv6 loopback must be blocked: {reason}");
        let (safe, reason) = p.is_url_safe("http://[fe80::1]/mcp").await;
        assert!(!safe, "IPv6 link-local must be blocked: {reason}");
    }

    #[tokio::test]
    async fn ipv4_mapped_ipv6_blocked() {
        let p = policy();
        let (safe, reason) = p.is_url_safe("http://[::ffff:127.0.0.1]/mcp").await;
        assert!(!safe, "mapped loopback must be blocked: {reason}");
        let (safe, reason) = p
            .is_url_safe("http://[::ffff:169.254.169.254]/latest/meta-data")
            .await;
        assert!(!safe, "mapped metadata IP must be blocked: {reason}");
    }

    #[tokio::test]
    async fn link_local_metadata_blocked() {
        let p = policy();
        let (safe, _) = p
            .is_url_safe("http://169.254.169.254/latest/meta-data")
            .await;
        assert!(!safe, "cloud metadata must be blocked");
    }

    #[tokio::test]
    async fn private_allowed_by_default() {
        let p = policy();
        let (safe, _) = p.is_url_safe("http://10.0.0.1/mcp").await;
        assert!(safe, "private IP allowed by default");
    }

    #[tokio::test]
    async fn private_blocked_in_strict_mode() {
        let mut state = (**policy().inner.read()).clone();
        state.block_private = true;
        let p = policy();
        *p.inner.write() = Arc::new(state);
        let (safe, _) = p.is_url_safe("http://10.0.0.1/mcp").await;
        assert!(!safe, "private IP blocked in strict mode");
        let (safe, _) = p.is_url_safe("http://[fd00::1]/mcp").await;
        assert!(!safe, "ULA blocked in strict mode");
    }

    #[tokio::test]
    async fn bad_scheme_blocked() {
        let p = policy();
        let (safe, _) = p.is_url_safe("file:///etc/passwd").await;
        assert!(!safe);
    }

    #[tokio::test]
    async fn unresolvable_hostname_fails_closed() {
        let p = policy();
        let (safe, reason) = p
            .is_url_safe("http://definitely-not-a-real-hostname.invalid/mcp")
            .await;
        assert!(!safe, "DNS failures must fail closed");
        assert!(reason.contains("failed to resolve") || reason.contains("no addresses"));
    }

    #[tokio::test]
    async fn ipv6_transition_bypasses_blocked() {
        let p = policy();
        for url in [
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::7f00:1]/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://[2002:7f00:1::1]/",
        ] {
            let (safe, reason) = p.is_url_safe(url).await;
            assert!(!safe, "{url} unexpectedly allowed: {reason}");
        }
    }

    #[test]
    fn resolver_filters_mapped_loopback() {
        let p = policy();
        assert!(p.is_blocked_resolved_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(p.is_blocked_resolved_ip("::127.0.0.1".parse().unwrap()));
        assert!(p.is_blocked_resolved_ip("64:ff9b::7f00:1".parse().unwrap()));
        assert!(!p.is_blocked_resolved_ip("8.8.8.8".parse().unwrap()));
    }
}
