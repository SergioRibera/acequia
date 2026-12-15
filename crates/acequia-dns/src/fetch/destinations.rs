//! Which addresses a download may connect to, and how list URLs appear in
//! logs and errors.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use acequia_core::PublicUnicast;

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Addresses a [`Fetcher`](super::Fetcher) may download from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Destinations {
    /// Public unicast addresses only ([`PublicUnicast`]): loopback,
    /// private, shared (CGNAT and the mesh's IPv4 aliases), link-local
    /// (cloud metadata included), unique local (the mesh's ULAs),
    /// multicast, documentation, benchmarking and reserved ranges are
    /// refused, as are NAT64, 6to4, Teredo and IPv4-compatible IPv6
    /// addresses (they reach IPv4 destinations this check cannot see);
    /// IPv4-mapped addresses are checked as IPv4. This holds whether the URL names an address as a
    /// literal, a name resolves to it or a redirect leads there. System
    /// proxies are not used, since they would resolve names out of reach
    /// of the check.
    #[default]
    Public,
    /// Any address the URL names or resolves to: for lists an organization
    /// serves from inside its network.
    Any,
}

impl Destinations {
    /// Whether a download may connect to `ip`.
    #[must_use]
    pub fn admits(self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Public => ip.is_public_unicast(),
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

/// A list URL as logs and errors show it: `scheme://host[:port]`, since
/// paths, queries and user info of list URLs may hold access tokens.
#[derive(Clone, Copy, Debug)]
pub struct UrlOrigin<'a>(pub &'a str);

impl fmt::Display for UrlOrigin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Ok(url) = Url::parse(self.0) else {
            return f.write_str("<invalid URL>");
        };
        let Some(host) = url.host_str() else {
            return write!(f, "{}:", url.scheme());
        };
        write!(f, "{}://{host}", url.scheme())?;
        match url.port() {
            Some(port) => write!(f, ":{port}"),
            None => Ok(()),
        }
    }
}

/// The system resolver, keeping only the addresses `destinations` admits.
pub(super) struct GuardedResolver {
    pub(super) destinations: Destinations,
}

/// Why a name was not resolved to a destination.
#[derive(Debug, thiserror::Error)]
#[error("{name} resolves to no address downloads may use")]
struct NoAdmittedAddress {
    name: String,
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
                return Err(NoAdmittedAddress { name: host }.into());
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
            "100.100.100.100",
            "100.127.255.254",
            "192.0.0.8",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::",
            "::1",
            "::127.0.0.1",
            "100::1",
            "fe80::1",
            "fec0::1",
            "fd00:ec2::254",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2001:0:4136:e378::1",
            "2001:db8::1",
        ];
        for ip in refused {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!Destinations::Public.admits(ip), "{ip} admitted");
            assert!(Destinations::Any.admits(ip));
        }
        for ip in [
            "1.1.1.1",
            "9.9.9.9",
            "93.184.216.34",
            "100.128.0.1",
            "2606:4700::1111",
            "2620:fe::fe",
            "2a00:1450::1",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(Destinations::Public.admits(ip), "{ip} refused");
        }
    }

    #[test]
    fn public_is_the_default() {
        assert_eq!(Destinations::default(), Destinations::Public);
    }

    #[test]
    fn origins_drop_paths_queries_and_credentials() {
        assert_eq!(
            UrlOrigin("https://user:secret@lists.example:8443/a/b.txt?token=x#y").to_string(),
            "https://lists.example:8443"
        );
        assert_eq!(
            UrlOrigin("http://user:pw@[2001:db8::1]:8080/x").to_string(),
            "http://[2001:db8::1]:8080"
        );
        assert_eq!(
            UrlOrigin("http://lists.example/x").to_string(),
            "http://lists.example"
        );
        assert_eq!(UrlOrigin("not a url").to_string(), "<invalid URL>");
    }
}
