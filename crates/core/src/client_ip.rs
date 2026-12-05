//! Which address a request comes from, behind proxies that cannot be
//! bypassed. Only a header the proxy in front of Carrack sets itself can be
//! trusted: `X-Forwarded-For` arrives with whatever the client put in it, and
//! a proxy appends to it, so only its last entry (the one that proxy added) is
//! the client's address.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use axum::http::{HeaderMap, HeaderName};

const FORWARDED_FOR: &str = "x-forwarded-for";
const FLY_CLIENT_IP: &str = "fly-client-ip";

/// Where client addresses come from (`CARRACK_CLIENT_IP_HEADER`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ClientIp {
    /// The TCP peer: no proxy in front.
    #[default]
    Peer,
    /// The last `X-Forwarded-For` entry, which the one proxy in front added.
    ForwardedFor,
    /// A header the proxy in front sets to the client's address, replacing
    /// any the client sent: `Fly-Client-IP`, `CF-Connecting-IP`, `X-Real-IP`.
    Header(HeaderName),
}

impl ClientIp {
    /// The configured source, else `Fly-Client-IP` on Fly.io (`FLY_APP_NAME`
    /// is set), else the last `X-Forwarded-For` entry when proxy headers are
    /// trusted (`CARRACK_TRUST_PROXY_HEADERS`), else the peer.
    pub fn configured(header: Option<ClientIp>, trust_proxy_headers: bool) -> Self {
        let on_fly = std::env::var_os("FLY_APP_NAME").is_some();
        Self::choose(header, on_fly, trust_proxy_headers)
    }

    fn choose(header: Option<ClientIp>, on_fly: bool, trust_proxy_headers: bool) -> Self {
        match header {
            Some(source) => source,
            None if on_fly => Self::Header(HeaderName::from_static(FLY_CLIENT_IP)),
            None if trust_proxy_headers => Self::ForwardedFor,
            None => Self::Peer,
        }
    }

    /// The client's address: from the header when it holds one, else the
    /// peer (a request that did not pass the proxy, such as a health check on
    /// the private network).
    pub fn resolve(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
        let value = match self {
            Self::Peer => None,
            Self::ForwardedFor => {
                headers.get_all(FORWARDED_FOR).iter().next_back().and_then(|v| v.to_str().ok()?.rsplit(',').next())
            }
            Self::Header(name) => headers.get(name).and_then(|v| v.to_str().ok()),
        };
        value.and_then(parse).or(peer)
    }
}

/// An address as proxies write it: `203.0.113.7`, `2001:db8::1`, or with a
/// port (`203.0.113.7:4711`, `[2001:db8::1]:4711`).
fn parse(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    value.parse().ok().or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
}

impl FromStr for ClientIp {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim().to_ascii_lowercase();
        match value.as_str() {
            "peer" => Ok(Self::Peer),
            FORWARDED_FOR => Ok(Self::ForwardedFor),
            _ => HeaderName::from_str(&value)
                .map(Self::Header)
                .map_err(|_| format!("{value} is not a header name, `x-forwarded-for`, or `peer`")),
        }
    }
}

impl fmt::Display for ClientIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer => f.write_str("peer"),
            Self::ForwardedFor => f.write_str(FORWARDED_FOR),
            Self::Header(name) => f.write_str(name.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(HeaderName::from_str(name).unwrap(), HeaderValue::from_str(value).unwrap());
        }
        map
    }

    const PEER: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));

    #[test]
    fn forwarded_for_trusts_only_the_entry_the_proxy_added() {
        let spoofed = headers(&[("x-forwarded-for", "1.2.3.4, 203.0.113.7")]);
        assert_eq!(ClientIp::ForwardedFor.resolve(&spoofed, PEER), "203.0.113.7".parse().ok());
        let lines = headers(&[("x-forwarded-for", "1.2.3.4"), ("x-forwarded-for", "5.6.7.8, 203.0.113.7")]);
        assert_eq!(ClientIp::ForwardedFor.resolve(&lines, PEER), "203.0.113.7".parse().ok());
        let garbage = headers(&[("x-forwarded-for", "1.2.3.4, not-an-ip")]);
        assert_eq!(ClientIp::ForwardedFor.resolve(&garbage, PEER), PEER);
        assert_eq!(ClientIp::ForwardedFor.resolve(&HeaderMap::new(), PEER), PEER);
    }

    #[test]
    fn a_proxy_header_ignores_forwarded_for() {
        let fly: ClientIp = "Fly-Client-IP".parse().unwrap();
        let request = headers(&[("x-forwarded-for", "1.2.3.4"), ("fly-client-ip", "[2001:db8::7]:4711")]);
        assert_eq!(fly.resolve(&request, PEER), "2001:db8::7".parse().ok());
        assert_eq!(fly.resolve(&headers(&[("x-forwarded-for", "1.2.3.4")]), PEER), PEER);
        assert_eq!(ClientIp::Peer.resolve(&request, PEER), PEER);
    }

    #[test]
    fn the_source_defaults_per_platform() {
        let fly = ClientIp::Header(HeaderName::from_static("fly-client-ip"));
        assert_eq!(ClientIp::choose(None, true, false), fly);
        assert_eq!(ClientIp::choose(None, true, true), fly);
        assert_eq!(ClientIp::choose(None, false, true), ClientIp::ForwardedFor);
        assert_eq!(ClientIp::choose(None, false, false), ClientIp::Peer);
        assert_eq!(ClientIp::choose(Some(ClientIp::Peer), true, true), ClientIp::Peer);
        assert_eq!("X-Forwarded-For".parse::<ClientIp>(), Ok(ClientIp::ForwardedFor));
        assert_eq!("cf-connecting-ip".parse::<ClientIp>().unwrap().to_string(), "cf-connecting-ip");
        assert!("not a header".parse::<ClientIp>().is_err());
    }
}
