//! The reverse proxies that the gateway believes about the address of a client.
//!
//! `MCP_TRUSTED_PROXY_CIDRS` lists addresses, networks and host names. A
//! container gets a new address whenever it is created again, so the Compose
//! and Swarm files name coreX's own Angie instead. A name stands for exactly
//! the addresses that DNS has for it now: not for its network, where the
//! gateway also sees clients of its published port.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use futures::future::BoxFuture;
use ipnet::IpNet;
use parking_lot::RwLock;

/// How often names are looked up in the background.
const REFRESH: Duration = Duration::from_secs(5);
/// How soon a request from an unknown address may cause another lookup.
const RETRY: Duration = Duration::from_secs(1);
/// How long the last answer counts while DNS does not give a new one. Not
/// forever: Docker also gives none for a container that is gone, and another
/// one can have its address by then.
const KEEP: Duration = Duration::from_secs(30);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

type Resolver = Box<dyn Fn(String) -> BoxFuture<'static, io::Result<Vec<IpAddr>>> + Send + Sync>;

/// Where a request came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// The address for rate limits, lockouts and `ip.src`.
    pub ip: String,
    /// `X-Forwarded-Proto` is from a trusted proxy.
    pub proto_trusted: bool,
    /// `X-Forwarded-Host` is too. Never from a proxy trusted by name: Angie
    /// sends the host in `Host`, and with a config from before this check it
    /// passes on an `X-Forwarded-Host` that the client made up.
    pub host_trusted: bool,
}

#[derive(Default)]
struct Known {
    names: HashMap<String, (Vec<IpAddr>, Instant)>,
    asked: Option<Instant>,
    /// The last lookup ran into `LOOKUP_TIMEOUT`.
    stalled: bool,
}

pub struct TrustedProxies {
    nets: Vec<IpNet>,
    names: Vec<String>,
    /// Further trusted proxies to skip from the right of X-Forwarded-For.
    hops: usize,
    resolver: Resolver,
    known: RwLock<Known>,
    /// Held during a lookup, so that there is one at a time.
    lookup: tokio::sync::Mutex<()>,
}

impl TrustedProxies {
    pub fn from_env() -> Arc<Self> {
        let hops = std::env::var("MCP_XFF_TRUSTED_HOPS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        let raw = std::env::var("MCP_TRUSTED_PROXY_CIDRS").unwrap_or_default();
        Self::new(&raw, hops, Box::new(|name| Box::pin(resolve(name))))
    }

    fn new(raw: &str, hops: usize, resolver: Resolver) -> Arc<Self> {
        let (nets, names) = parse(raw);
        Arc::new(Self {
            nets,
            names,
            hops,
            resolver,
            known: Default::default(),
            lookup: Default::default(),
        })
    }

    /// Keep the addresses of the names current until the gateway stops.
    pub fn watch(self: &Arc<Self>) {
        if self.names.is_empty() {
            return;
        }
        let proxies = self.clone();
        tokio::spawn(async move {
            loop {
                proxies.look_up(Duration::ZERO).await;
                tokio::time::sleep(REFRESH).await;
            }
        });
    }

    /// Who sent a request. X-Forwarded-* are the client's own words unless the
    /// TCP peer is a trusted proxy. A client that can reach the published port
    /// of the gateway must not be able to choose the address used for rate
    /// limits, lockouts and `ip.src` with a header.
    pub async fn client(&self, headers: &HeaderMap, peer: SocketAddr) -> Client {
        let ip = peer.ip();
        let by_address = self.nets.iter().any(|net| net.contains(&ip));
        let trusted = by_address
            || (headers.contains_key("x-forwarded-for") && self.is_named_proxy(ip).await);
        let forwarded = trusted.then(|| self.forwarded_for(headers)).flatten();
        Client {
            ip: forwarded.unwrap_or(ip).to_string(),
            proto_trusted: trusted,
            host_trusted: by_address,
        }
    }

    /// With one appending proxy the right-most entry is the client. Each
    /// further trusted proxy adds one entry to skip. `None` if that uses up the
    /// header: the left-most entry could be from the client itself.
    fn forwarded_for(&self, headers: &HeaderMap) -> Option<IpAddr> {
        headers
            .get("x-forwarded-for")?
            .to_str()
            .ok()?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .rev()
            .nth(self.hops)?
            .parse()
            .ok()
    }

    async fn is_named_proxy(&self, ip: IpAddr) -> bool {
        if self.names.is_empty() {
            return false;
        }
        // Angie may just have been created again. While DNS does not answer,
        // only the lookups in the background wait for it.
        if !self.is_known(ip) && !self.known.read().stalled {
            self.look_up(RETRY).await;
        }
        self.is_known(ip)
    }

    fn is_known(&self, ip: IpAddr) -> bool {
        self.known
            .read()
            .names
            .values()
            .any(|(ips, _)| ips.contains(&ip))
    }

    /// Look all names up, unless that was done less than `min_age` ago.
    async fn look_up(&self, min_age: Duration) {
        let _one_at_a_time = self.lookup.lock().await;
        if matches!(self.known.read().asked, Some(at) if at.elapsed() < min_age) {
            return;
        }
        let answers = futures::future::join_all(self.names.iter().map(|name| async move {
            let answer = tokio::time::timeout(LOOKUP_TIMEOUT, (self.resolver)(name.clone())).await;
            (name, answer)
        }))
        .await;

        let now = Instant::now();
        let mut known = self.known.write();
        let first = known.asked.replace(now).is_none();
        known.stalled = answers.iter().any(|(_, answer)| answer.is_err());
        for (name, answer) in answers {
            let before = known.names.get(name).map(|(ips, _)| ips.clone());
            match answer.ok().and_then(Result::ok) {
                Some(mut ips) => {
                    ips.sort();
                    ips.dedup();
                    known.names.insert(name.clone(), (ips, now));
                }
                // No such name, or no answer: the caller cannot tell.
                None => known
                    .names
                    .retain(|n, (_, at)| n != name || now.duration_since(*at) < KEEP),
            }
            let after = known.names.get(name).map(|(ips, _)| ips);
            if first || before.as_ref() != after {
                match after {
                    Some(ips) => tracing::info!("Trusted proxy {name} has the address {ips:?}"),
                    None if before.is_some() => tracing::error!(
                        "Trusted proxy {name} is no longer in DNS, or DNS does not answer: \
                         until it is, all its clients share its address for rate limits and lockouts"
                    ),
                    None => tracing::warn!("Trusted proxy {name} is not in DNS"),
                }
            }
        }
    }
}

/// Look up a complete name. The dot at the end keeps the resolver from trying
/// the search domains of the host, where somebody else can have that name.
async fn resolve(name: String) -> io::Result<Vec<IpAddr>> {
    let absolute = format!("{}.", name.trim_end_matches('.'));
    Ok(tokio::net::lookup_host((absolute, 0))
        .await?
        .map(|addr| addr.ip())
        .collect())
}

fn parse(raw: &str) -> (Vec<IpNet>, Vec<String>) {
    let (mut nets, mut names) = (Vec::new(), Vec::new());
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(net) = entry.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = entry.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else if is_host_name(entry) {
            names.push(entry.to_string());
        } else if !entry.eq_ignore_ascii_case("none") {
            tracing::warn!("MCP_TRUSTED_PROXY_CIDRS: ignoring {entry:?}, which is no address, network or host name");
        }
    }
    (nets, names)
}

/// Not `none`, which stands for no proxy at all, and nothing that ends in a
/// number: that is a mistyped address.
fn is_host_name(s: &str) -> bool {
    let last = s.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    !s.eq_ignore_ascii_case("none")
        && !last.is_empty()
        && !last.bytes().all(|b| b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Proxies with a DNS of their own, which a test can change.
    pub(crate) type Dns = Arc<RwLock<HashMap<String, Vec<IpAddr>>>>;

    pub(crate) fn proxies(raw: &str, hops: usize) -> (Arc<TrustedProxies>, Dns, Arc<AtomicUsize>) {
        let dns = Dns::default();
        let lookups = Arc::new(AtomicUsize::new(0));
        let (d, n) = (dns.clone(), lookups.clone());
        let resolver: Resolver = Box::new(move |name| {
            n.fetch_add(1, Ordering::SeqCst);
            let answer = d.read().get(&name).cloned();
            Box::pin(async move { answer.ok_or_else(|| io::Error::other("no such name")) })
        });
        (TrustedProxies::new(raw, hops, resolver), dns, lookups)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn peer(s: &str) -> SocketAddr {
        SocketAddr::new(ip(s), 4444)
    }

    fn xff(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn xff_from_an_untrusted_peer_is_ignored() {
        let (p, _, _) = proxies("", 0);
        let c = p.client(&xff("203.0.113.9"), peer("198.51.100.20")).await;
        assert_eq!(c.ip, "198.51.100.20");
        assert!(!c.proto_trusted && !c.host_trusted);
    }

    #[tokio::test]
    async fn the_rightmost_xff_entry_counts_from_a_trusted_network() {
        let headers = xff("198.51.100.1, 203.0.113.9");
        for (hops, client) in [
            (0, "203.0.113.9"),
            (1, "198.51.100.1"),
            // More hops than entries must not end at the left-most entry.
            (2, "10.0.0.2"),
        ] {
            let (p, _, _) = proxies("10.0.0.0/24", hops);
            let c = p.client(&headers, peer("10.0.0.2")).await;
            assert_eq!(c.ip, client);
            assert!(c.proto_trusted && c.host_trusted);
        }
        let (p, _, _) = proxies("10.0.0.2", 0);
        let c = p.client(&xff("not-an-ip"), peer("10.0.0.2")).await;
        assert_eq!(c.ip, "10.0.0.2");
    }

    #[tokio::test]
    async fn a_name_stands_for_its_address_and_nothing_else() {
        let (p, dns, _) = proxies("angie,angie2", 0);
        dns.write().insert("angie".into(), vec![ip("172.20.0.8")]);

        let c = p.client(&xff("203.0.113.9"), peer("172.20.0.8")).await;
        assert_eq!(c.ip, "203.0.113.9");
        assert!(c.proto_trusted);
        assert!(!c.host_trusted, "Angie may pass on the client's own value");

        // Others in the same network, such as the gateway of the bridge that
        // published ports can come from.
        for other in ["172.20.0.1", "172.20.0.9"] {
            let c = p.client(&xff("203.0.113.9"), peer(other)).await;
            assert_eq!(c.ip, other);
            assert!(!c.proto_trusted);
        }
    }

    #[tokio::test]
    async fn a_new_address_is_found_and_the_old_one_dropped() {
        let (p, dns, lookups) = proxies("angie", 0);
        dns.write().insert("angie".into(), vec![ip("172.20.0.8")]);
        let headers = xff("203.0.113.9");
        let from = async |addr| p.client(&headers, peer(addr)).await.ip;
        assert_eq!(from("172.20.0.8").await, "203.0.113.9");

        dns.write().insert("angie".into(), vec![ip("172.20.0.12")]);
        // Strangers cannot make it ask DNS for every request.
        for _ in 0..50 {
            assert_eq!(from("198.51.100.20").await, "198.51.100.20");
        }
        assert_eq!(lookups.load(Ordering::SeqCst), 1);

        p.known.write().asked = Instant::now().checked_sub(RETRY);
        assert_eq!(from("172.20.0.12").await, "203.0.113.9");
        assert_eq!(from("172.20.0.8").await, "172.20.0.8");
    }

    #[tokio::test]
    async fn a_missing_answer_counts_only_for_a_while() {
        let (p, dns, _) = proxies("angie", 0);
        dns.write().insert("angie".into(), vec![ip("172.20.0.8")]);
        p.look_up(Duration::ZERO).await;
        dns.write().clear();
        p.look_up(Duration::ZERO).await;
        assert!(p.is_known(ip("172.20.0.8")));

        p.known.write().names.get_mut("angie").unwrap().1 =
            Instant::now().checked_sub(KEEP).unwrap();
        p.look_up(Duration::ZERO).await;
        assert!(!p.is_known(ip("172.20.0.8")));
    }

    #[tokio::test]
    async fn requests_do_not_wait_for_a_dns_that_is_silent() {
        let (_, dns, lookups) = proxies("", 0);
        let (d, n) = (dns.clone(), lookups.clone());
        let resolver: Resolver = Box::new(move |name| {
            n.fetch_add(1, Ordering::SeqCst);
            let answer = d.read().get(&name).cloned();
            Box::pin(async move {
                match answer {
                    Some(ips) => Ok(ips),
                    None => std::future::pending().await,
                }
            })
        });
        let p = TrustedProxies::new("angie", 0, resolver);
        p.look_up(Duration::ZERO).await;
        p.known.write().asked = Instant::now().checked_sub(RETRY);
        let headers = xff("203.0.113.9");
        let c = p.client(&headers, peer("172.20.0.8")).await;
        assert_eq!(c.ip, "172.20.0.8");
        assert_eq!(lookups.load(Ordering::SeqCst), 1);

        // The next lookup in the background finds it again.
        dns.write().insert("angie".into(), vec![ip("172.20.0.8")]);
        p.look_up(Duration::ZERO).await;
        let c = p.client(&headers, peer("172.20.0.8")).await;
        assert_eq!(c.ip, "203.0.113.9");
        assert!(!p.known.read().stalled);
    }

    #[test]
    fn parses_addresses_networks_and_names() {
        let (nets, names) = parse(" 10.0.0.2, 10.1.0.0/16 ,::1/128,2001:db8::1, tasks.angie,");
        let nets: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(
            nets,
            ["10.0.0.2/32", "10.1.0.0/16", "::1/128", "2001:db8::1/128"]
        );
        assert_eq!(names, ["tasks.angie"]);
        for nobody in ["", "none", "None", "10.0.0.256", "10.0.0.0/33", "a b", "."] {
            let (nets, names) = parse(nobody);
            assert!(nets.is_empty() && names.is_empty(), "{nobody:?}");
        }
    }
}
