//! Outbound HTTP to URLs that users configure: pull-through cache upstreams,
//! OIDC discovery, key sets, and token endpoints, and whatever those point at
//! (Docker's token realm, redirects). An org administrator chooses these
//! URLs, so without a guard they could make Carrack fetch cloud metadata
//! (`169.254.169.254`), its own loopback services, or the private network,
//! and read the answer back.
//!
//! [`Client`] refuses every address that is not globally routable, unless
//! the operator allows it (`CARRACK_OUTBOUND_ALLOW_CIDRS`):
//! - hostnames are checked by its DNS resolver as they are connected to, so
//!   a name that resolves differently at request time (DNS rebinding) and
//!   names reached through redirects are covered;
//! - literal IP hosts never reach a resolver, so requests and redirects to
//!   them are checked before they are sent;
//! - redirects are capped, and never go from `https` to `http`.

pub mod dns;

use std::{
    error::Error as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock},
};

use ipnet::IpNet;
use reqwest::{
    Method, RequestBuilder,
    dns::{Addrs, Name, Resolve, Resolving},
    redirect,
};
use url::{Host, Url};

/// How many redirects a request follows at most.
pub const MAX_REDIRECTS: usize = 5;

/// A request Carrack will not send.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(String);

/// Which addresses outbound requests may reach: every globally routable one,
/// and the operator's allowed ranges.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    allow: Vec<IpNet>,
}

impl Policy {
    pub fn new(allow: Vec<IpNet>) -> Self {
        Self { allow }
    }

    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        is_global(ip) || self.allow.iter().any(|net| net.contains(&ip))
    }

    fn refuse(&self, host: &str, ip: IpAddr) -> Refused {
        Refused(format!(
            "{host} is {ip}, which is not a public address; to reach it, add it to CARRACK_OUTBOUND_ALLOW_CIDRS"
        ))
    }

    /// Checks a URL a user is saving: an `http` or `https` URL whose host
    /// is, or resolves only to, addresses the policy permits. Requests check
    /// again when they connect, since DNS can change in between.
    pub async fn check_url(&self, url: &str) -> Result<Url, Refused> {
        let parsed = parse(url)?;
        match parsed.host() {
            Some(Host::Ipv4(ip)) => self.check_ip(url, IpAddr::V4(ip))?,
            Some(Host::Ipv6(ip)) => self.check_ip(url, IpAddr::V6(ip))?,
            Some(Host::Domain(domain)) => {
                let port = parsed.port_or_known_default().unwrap_or(443);
                let addrs = tokio::net::lookup_host((domain, port))
                    .await
                    .map_err(|err| Refused(format!("{domain} does not resolve: {err}")))?;
                for addr in addrs {
                    self.check_ip(domain, addr.ip())?;
                }
            }
            None => return Err(Refused(format!("{url} has no host"))),
        }
        Ok(parsed)
    }

    fn check_ip(&self, host: &str, ip: IpAddr) -> Result<(), Refused> {
        if self.permits(ip) { Ok(()) } else { Err(self.refuse(host, ip)) }
    }

    /// Why following a redirect from `previous` (oldest first) to `next`
    /// is refused, if it is.
    fn redirect_refusal(&self, previous: &[Url], next: &Url) -> Option<String> {
        if previous.len() > MAX_REDIRECTS {
            return Some(format!("more than {MAX_REDIRECTS} redirects"));
        }
        if previous.last().is_some_and(|from| from.scheme() == "https") && next.scheme() != "https" {
            return Some(format!("refusing a redirect from https to {next}"));
        }
        let ip = match next.host() {
            Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
            Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
            _ => return None,
        };
        (!self.permits(ip)).then(|| format!("refusing a redirect: {}", self.refuse(next.as_str(), ip)))
    }

    /// A client for user-configured URLs. `builder` carries the caller's
    /// timeouts and user agent; the resolver and redirect policy are set here.
    pub fn client(&self, builder: reqwest::ClientBuilder, follow_redirects: bool) -> Client {
        let policy = Arc::new(self.clone());
        let redirects = match follow_redirects {
            false => redirect::Policy::none(),
            true => {
                let policy = policy.clone();
                redirect::Policy::custom(move |attempt| {
                    match policy.redirect_refusal(attempt.previous(), attempt.url()) {
                        Some(reason) => attempt.error(Refused(reason)),
                        None => attempt.follow(),
                    }
                })
            }
        };
        let http = builder
            .dns_resolver(Arc::new(Resolver { policy: policy.clone() }))
            .redirect(redirects)
            .build()
            .expect("the outbound HTTP client builds");
        Client { http, policy }
    }
}

/// An HTTP client that only reaches what its [`Policy`] permits.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    policy: Arc<Policy>,
}

impl Client {
    /// Starts a request, refusing URLs that are not `http(s)` or whose host
    /// is an IP address the policy does not permit.
    pub fn request(&self, method: Method, url: &str) -> Result<RequestBuilder, Refused> {
        let parsed = parse(url)?;
        match parsed.host() {
            Some(Host::Ipv4(ip)) => self.policy.check_ip(url, IpAddr::V4(ip))?,
            Some(Host::Ipv6(ip)) => self.policy.check_ip(url, IpAddr::V6(ip))?,
            Some(Host::Domain(_)) => {}
            None => return Err(Refused(format!("{url} has no host"))),
        }
        Ok(self.http.request(method, parsed))
    }

    pub fn get(&self, url: &str) -> Result<RequestBuilder, Refused> {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: &str) -> Result<RequestBuilder, Refused> {
        self.request(Method::POST, url)
    }
}

/// A reqwest error and its causes, without its URL (which can carry
/// credentials). reqwest's own message hides why a connection failed.
pub fn describe(err: reqwest::Error) -> String {
    let err = err.without_url();
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

fn parse(url: &str) -> Result<Url, Refused> {
    let parsed: Url = url.parse().map_err(|err| Refused(format!("{url:?} is not a URL: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Refused(format!("{url} is not an http or https URL")));
    }
    Ok(parsed)
}

/// Resolves hostnames, refusing a name if any of its addresses is one the
/// policy does not permit.
struct Resolver {
    policy: Arc<Policy>,
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if let Some(refused) = addrs.iter().find(|addr| !policy.permits(addr.ip())) {
                return Err(Box::new(policy.refuse(&host, refused.ip())) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// IPv4 addresses written as IPv6 (mapped, compatible, NAT64, 6to4) are
/// judged as the IPv4 address they carry.
fn canonical(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let segments = v6.segments();
    let embedded = |high: u16, low: u16| IpAddr::V4(Ipv4Addr::from(((high as u32) << 16) | low as u32));
    match segments {
        [0, 0, 0, 0, 0, 0, high, low] if v6 != Ipv6Addr::UNSPECIFIED && v6 != Ipv6Addr::LOCALHOST => {
            embedded(high, low)
        }
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => embedded(high, low),
        [0x2002, high, low, ..] => embedded(high, low),
        _ => ip,
    }
}

/// Special-purpose ranges inside what would otherwise be routable (the IANA
/// special-purpose registries): private, CGNAT, loopback, link-local (cloud
/// metadata), protocol assignments, documentation, benchmarking, relays,
/// multicast, and reserved space.
const SPECIAL: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "2001::/23",
    "2001:db8::/32",
    "3fff::/20",
];

/// IPv6 is routable only in global unicast space, `2000::/3`.
fn is_global(ip: IpAddr) -> bool {
    static SPECIAL_NETS: LazyLock<Vec<IpNet>> =
        LazyLock::new(|| SPECIAL.iter().map(|net| net.parse().expect("special ranges parse")).collect());
    let unicast = match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xe000) == 0x2000,
    };
    unicast && !SPECIAL_NETS.iter().any(|net| net.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_global_addresses_by_default() {
        let policy = Policy::default();
        for refused in [
            "127.0.0.1",
            "127.1.2.3",
            "10.0.0.1",
            "172.16.5.4",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "192.0.2.10",
            "198.51.100.7",
            "203.0.113.9",
            "198.18.0.1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
            "2001::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "fec0::1",
            "100::1",
        ] {
            assert!(!policy.permits(ip(refused)), "{refused} must be refused");
        }
        for permitted in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(policy.permits(ip(permitted)), "{permitted} must be permitted");
        }
    }

    #[test]
    fn the_allow_list_opens_ranges() {
        let policy = Policy::new(vec!["10.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]);
        assert!(policy.permits(ip("10.20.30.40")));
        assert!(policy.permits(ip("::ffff:10.1.1.1")), "mapped forms match the IPv4 range");
        assert!(policy.permits(ip("::1")));
        assert!(!policy.permits(ip("127.0.0.1")));
        assert!(!policy.permits(ip("169.254.169.254")));
    }

    #[tokio::test]
    async fn urls_are_checked_when_saved() {
        let policy = Policy::default();
        for refused in [
            "http://127.0.0.1:5000",
            "http://169.254.169.254/latest",
            "http://10.0.0.1",
            "http://[::1]:80",
            "http://localhost:8080",
            "ftp://example.com",
            "not a url",
        ] {
            assert!(policy.check_url(refused).await.is_err(), "{refused} must be refused");
        }
        let allowed = Policy::new(vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]);
        assert!(allowed.check_url("http://localhost:8080").await.is_ok());
        assert!(allowed.check_url("http://127.0.0.1:5000/v2").await.is_ok());
    }

    #[tokio::test]
    async fn requests_to_literal_addresses_are_refused() {
        let client = Policy::default().client(reqwest::Client::builder(), true);
        for refused in
            ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data", "http://10.0.0.1/", "http://[::1]/"]
        {
            assert!(client.get(refused).is_err(), "{refused} must be refused");
        }
        assert!(client.get("https://registry.npmjs.org/express").is_ok());
    }

    #[tokio::test]
    async fn names_resolving_to_refused_addresses_fail_to_connect() {
        let client = Policy::default().client(reqwest::Client::builder(), true);
        let err = client.get("http://localhost:9/").unwrap().send().await.unwrap_err();
        let message = describe(err);
        assert!(message.contains("not a public address"), "{message}");
    }

    #[test]
    fn redirects() {
        let policy = Policy::new(vec!["127.0.0.1/32".parse().unwrap()]);
        let url = |s: &str| s.parse::<Url>().unwrap();
        let from = [url("https://example.com/a")];
        assert!(policy.redirect_refusal(&from, &url("https://cdn.example.com/b")).is_none());
        assert!(policy.redirect_refusal(&from, &url("http://cdn.example.com/b")).unwrap().contains("https to"));
        assert!(policy.redirect_refusal(&from, &url("https://169.254.169.254/")).is_some());
        assert!(policy.redirect_refusal(&from, &url("https://[::1]/")).is_some());
        assert!(policy.redirect_refusal(&from, &url("https://127.0.0.1/")).is_none(), "allowed");
        let many: Vec<Url> = (0..=MAX_REDIRECTS).map(|i| url(&format!("https://example.com/{i}"))).collect();
        assert!(policy.redirect_refusal(&many, &url("https://example.com/next")).unwrap().contains("redirects"));
    }
}
