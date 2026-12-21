//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`): the
//! parsers of untrusted input that are private to this crate. Each one
//! asserts the invariants the callers rely on, so a violation is a crash
//! the fuzzer reports.

use std::net::IpAddr;

use acequia_core::{
    IpNetwork, OrgDomain, OrgId, OrgPrefix, OrgSigningKey, PostureReport, PublicUnicast as _,
};
use hyper::Method;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};

use crate::WebhookDestinations;
use crate::api::ForwardedHeader;
use crate::api::client::client_address;
use crate::api::routes::Route;
use crate::service::convert::{class_of, parse_class};
use crate::service::webhooks::target::{Reach, check};

/// The organization the targets check against.
fn organization() -> (OrgDomain, OrgPrefix, OrgId) {
    let org = OrgSigningKey::from_secret(&[7; 32]).public_key().org_id();
    let domain = OrgDomain::try_from("acme.example").expect("invariant: a valid domain literal");
    (domain, OrgPrefix::from(org), org)
}

/// Checks `text` as a webhook URL under both destination rules.
///
/// # Panics
///
/// When a URL the public rules admit reaches a non-public address
/// outside the mesh, a mesh address outside the organization's `/48`, or
/// carries user info or a fragment.
pub fn webhook_url(text: &str) {
    let (domain, prefix, _) = organization();
    if let Ok(checked) = check(text, &domain, prefix, WebhookDestinations::Public) {
        assert!(checked.url.username().is_empty() && checked.url.password().is_none());
        assert!(checked.url.fragment().is_none());
        match checked.host {
            Reach::Address(ip) => {
                assert!(ip.is_public_unicast(), "public rules admitted {ip}");
                assert_eq!(checked.url.scheme(), "https");
            }
            Reach::MeshAddress(IpAddr::V6(ip)) => assert!(prefix.contains(ip)),
            Reach::MeshAddress(IpAddr::V4(ip)) => panic!("IPv4 {ip} taken as a mesh address"),
            Reach::Name(_) => assert_eq!(checked.url.scheme(), "https"),
            Reach::MeshName(label) => assert!(!label.is_empty() && !label.contains('.')),
        }
    }
    let _ = check(text, &domain, prefix, WebhookDestinations::Any);
}

/// Parses `method` and `path` as an API route.
pub fn api_route(method: &[u8], path: &str) {
    let Ok(method) = Method::from_bytes(method) else {
        return;
    };
    let (_, _, org) = organization();
    let _ = Route::parse(&method, path, org);
}

/// The client address of a call from `peer` through proxies in
/// `trusted` carrying `headers` (name, value pairs).
///
/// # Panics
///
/// When the client address of an untrusted peer is not the peer itself.
pub fn client(peer: IpAddr, trusted: &[IpNetwork], headers: &[(&[u8], &[u8])]) {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        {
            map.append(name, value);
        }
    }
    let peer = peer.to_canonical();
    for header in [ForwardedHeader::XForwardedFor, ForwardedHeader::Forwarded] {
        let client = client_address(peer, &map, trusted, header);
        if !trusted.iter().any(|net| net.contains(peer)) {
            assert_eq!(client, peer, "an untrusted peer named its client");
        }
    }
}

/// Decodes `bytes` as a node's posture report (`ClientMessage::Posture`)
/// and stores its compliance class as text the way the coordinator does.
///
/// # Panics
///
/// When the stored class does not read back as the checks it was written
/// from: netmaps are computed from the stored text.
pub fn posture(bytes: &[u8]) {
    let (_, _, org) = organization();
    let Ok(report) = acequia_core::control::decode_value::<PostureReport>(bytes, Some(org)) else {
        return;
    };
    let (class, checks) = class_of(&report.values);
    assert_eq!(parse_class(&class), checks, "class {class:?}");
}
