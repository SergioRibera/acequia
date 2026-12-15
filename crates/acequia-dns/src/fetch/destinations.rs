//! Which addresses a download may connect to, and how list URLs appear in
//! logs and errors.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Addresses a [`Fetcher`](super::Fetcher) may download from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Destinations {
    /// Any address the URL names or resolves to. For nodes, whose lists
    /// may be served from inside the mesh.
    #[default]
    Any,
    /// Public unicast addresses only: loopback, private, shared (CGNAT),
    /// link-local (cloud metadata included), unique local, multicast,
    /// documentation and reserved ranges are refused, whether the URL
    /// names them as literals, a name resolves to them or a redirect
    /// leads there. System proxies are not used, since they would resolve
    /// names out of reach of the check.
    Public,
}

impl Destinations {
    /// Whether a download may connect to `ip`.
    #[must_use]
    pub fn admits(self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Public => is_public(ip),
        }
    }

    /// Whether a download may go to `url`: always for names (the resolver
    /// checks what they resolve to), by address for IP literals.
    pub(super) fn admits_url(self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        literal.parse::<IpAddr>().map_or(true, |ip| self.admits(ip))
    }
}

/// `scheme://host[:port]` of a list URL: what logs and errors carry, since
/// paths, queries and user info of list URLs may hold access tokens.
#[must_use]
pub fn origin(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => match (parsed.host_str(), parsed.port()) {
            (Some(host), Some(port)) => format!("{}://{host}:{port}", parsed.scheme()),
            (Some(host), None) => format!("{}://{host}", parsed.scheme()),
            (None, _) => format!("{}:", parsed.scheme()),
        },
        Err(_) => "(not a URL)".to_owned(),
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(ip),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // Shared address space (CGNAT), also the mesh's IPv4 aliases.
        || (a == 100 && (b & 0xc0) == 64)
        // IETF protocol assignments.
        || (a == 192 && b == 0 && c == 0)
        // Benchmarking.
        || (a == 198 && (b & 0xfe) == 18)
        // Reserved for future use.
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [first, second, ..] = ip.segments();
    // Global unicast is 2000::/3; everything else (loopback, unspecified,
    // unique local including the mesh, link-local, multicast, NAT64
    // prefixes) is refused.
    (first & 0xe000) == 0x2000
        // Documentation.
        && !(first == 0x2001 && second == 0x0db8)
}

/// The system resolver, keeping only the addresses `destinations` admits.
pub(super) struct GuardedResolver {
    pub(super) destinations: Destinations,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let destinations = self.destinations;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|addr| destinations.admits(addr.ip()))
                .collect();
            if found.is_empty() {
                return Err(format!("{host} resolves to no address downloads may use").into());
            }
            let addrs: Addrs = Box::new(found.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_destinations_refuse_internal_ranges() {
        let refused = [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.8",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "2001:db8::1",
        ];
        for ip in refused {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!Destinations::Public.admits(ip), "{ip} admitted");
            assert!(Destinations::Any.admits(ip));
        }
        for ip in ["1.1.1.1", "93.184.216.34", "100.128.0.1", "2606:4700::1111"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(Destinations::Public.admits(ip), "{ip} refused");
        }
    }

    #[test]
    fn origins_drop_paths_queries_and_credentials() {
        assert_eq!(
            origin("https://user:secret@lists.example:8443/a/b.txt?token=x#y"),
            "https://lists.example:8443"
        );
        assert_eq!(origin("http://lists.example/x"), "http://lists.example");
        assert_eq!(origin("not a url"), "(not a URL)");
    }
}
