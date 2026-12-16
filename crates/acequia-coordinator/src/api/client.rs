//! The client address of a call: the peer, unless the peer is a trusted
//! proxy, in which case the nearest address the configured forwarding
//! header names that is not itself a trusted proxy.

use std::net::IpAddr;

use acequia_core::IpNetwork;
use hyper::HeaderMap;
use serde::{Deserialize, Serialize};

/// The one forwarding header the trusted proxies write.
///
/// Only that header is read: proxies append to the header they maintain
/// and pass any other one through as the client sent it, so reading a
/// second header would let a client name its own address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardedHeader {
    /// `X-Forwarded-For`, what common proxies (nginx, Caddy, Traefik) write.
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239).
    Forwarded,
}

/// The address allowlists, limits and logs use for a call from `peer`.
pub(super) fn client_address(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted: &[IpNetwork],
    header: ForwardedHeader,
) -> IpAddr {
    let peer = peer.to_canonical();
    let is_trusted = |addr: IpAddr| trusted.iter().any(|net| net.contains(addr));
    if !is_trusted(peer) {
        return peer;
    }
    let hops = match header {
        ForwardedHeader::XForwardedFor => x_forwarded_for(headers),
        ForwardedHeader::Forwarded => forwarded_for(headers),
    };
    let Some(hops) = hops else {
        return peer;
    };
    // Walk from the proxy nearest us outwards; the first address no
    // trusted proxy vouches for is the client. Entries a client wrote
    // itself sit further left and are never reached past an untrusted one.
    for hop in hops.iter().rev() {
        match hop {
            Some(addr) if is_trusted(*addr) => {}
            Some(addr) => return addr.to_canonical(),
            // An unknown or obfuscated hop: the proxy could not tell, so
            // the last trusted address is all that is known.
            None => return peer,
        }
    }
    hops.first().copied().flatten().unwrap_or(peer)
}

/// The `for=` hops of every `Forwarded` header (RFC 7239), in order.
fn forwarded_for(headers: &HeaderMap) -> Option<Vec<Option<IpAddr>>> {
    let mut hops = Vec::new();
    for value in headers.get_all(hyper::header::FORWARDED) {
        let text = value.to_str().ok()?;
        for element in text.split(',') {
            let node = element.split(';').find_map(|pair| {
                let (key, value) = pair.trim().split_once('=')?;
                key.trim().eq_ignore_ascii_case("for").then(|| value.trim())
            });
            if let Some(node) = node {
                hops.push(parse_node(node));
            }
        }
    }
    (!hops.is_empty()).then_some(hops)
}

/// The hops of every `X-Forwarded-For` header, in order.
fn x_forwarded_for(headers: &HeaderMap) -> Option<Vec<Option<IpAddr>>> {
    let mut hops = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let text = value.to_str().ok()?;
        hops.extend(text.split(',').map(|hop| parse_node(hop.trim())));
    }
    (!hops.is_empty()).then_some(hops)
}

/// An address from a forwarding node: `1.2.3.4`, `1.2.3.4:5`,
/// `"[2001:db8::1]:5"` or `2001:db8::1`.
fn parse_node(node: &str) -> Option<IpAddr> {
    let node = node.trim_matches('"');
    if let Ok(addr) = node.parse::<IpAddr>() {
        return Some(addr);
    }
    if let Some(rest) = node.strip_prefix('[') {
        return rest.split_once(']')?.0.parse().ok();
    }
    node.rsplit_once(':')?.0.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn untrusted_peers_are_the_client() {
        let peer: IpAddr = "198.51.100.7".parse().unwrap();
        let spoofed = headers(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(
            client_address(peer, &spoofed, &[], ForwardedHeader::XForwardedFor),
            peer
        );
    }

    #[test]
    fn trusted_proxies_name_the_client() {
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let trusted = ["10.0.0.0/8".parse().unwrap()];
        let one = headers(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(
            client_address(proxy, &one, &trusted, ForwardedHeader::XForwardedFor),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        // A client prepending its own entry does not move the answer.
        let spoofed = headers(&[("x-forwarded-for", "192.0.2.1, 203.0.113.5, 10.0.0.9")]);
        assert_eq!(
            client_address(proxy, &spoofed, &trusted, ForwardedHeader::XForwardedFor),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        let forwarded = headers(&[("forwarded", "for=\"[2001:db8::5]:4711\";proto=https")]);
        assert_eq!(
            client_address(proxy, &forwarded, &trusted, ForwardedHeader::Forwarded),
            "2001:db8::5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_address(
                proxy,
                &HeaderMap::new(),
                &trusted,
                ForwardedHeader::XForwardedFor
            ),
            proxy
        );
        let unknown = headers(&[("forwarded", "for=unknown")]);
        assert_eq!(
            client_address(proxy, &unknown, &trusted, ForwardedHeader::Forwarded),
            proxy
        );
    }

    #[test]
    fn only_the_configured_header_names_the_client() {
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let trusted = ["10.0.0.0/8".parse().unwrap()];
        // The proxy appended the real client to X-Forwarded-For and passed
        // the client's own `Forwarded` through.
        let both = headers(&[
            ("forwarded", "for=192.0.2.1"),
            ("x-forwarded-for", "203.0.113.5"),
        ]);
        assert_eq!(
            client_address(proxy, &both, &trusted, ForwardedHeader::XForwardedFor),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        // And the reverse for a proxy that writes `Forwarded`.
        let both = headers(&[
            ("x-forwarded-for", "192.0.2.1"),
            ("forwarded", "for=203.0.113.5"),
        ]);
        assert_eq!(
            client_address(proxy, &both, &trusted, ForwardedHeader::Forwarded),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        // A configured header that is missing leaves the proxy as client.
        let other = headers(&[("forwarded", "for=192.0.2.1")]);
        assert_eq!(
            client_address(proxy, &other, &trusted, ForwardedHeader::XForwardedFor),
            proxy
        );
    }
}
