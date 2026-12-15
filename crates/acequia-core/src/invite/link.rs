//! Invite links: one URL carrying everything a device needs to join an
//! organization, so nobody types an address or a key.
//!
//! A link holds the invite code (a secret), the coordinator endpoints, the
//! coordinator's transport key and the organization key, both pinned by the
//! joining device, and the organization domain for display. Two forms carry
//! the same parameters:
//!
//! - `acequia://join?v=1&p=<payload>`, the custom scheme the app registers;
//! - `https://<host>/join#v=1&p=<payload>`, for places where custom schemes
//!   are not clickable. The payload sits in the fragment, which browsers
//!   never send to the web server.
//!
//! The payload is the unpadded base64url of a fixed, codec-independent
//! layout (version 1, all integers big endian):
//!
//! ```text
//! invite id (16) | invite secret (20) | coordinator key (32) | org key (32)
//! | domain length (1) | domain | endpoint count (1)
//! | endpoints: tag (1: 4 = IPv4, 6 = IPv6, 0 = name) | address (4 / 16 / length (1) + name) | port (2)
//! | checksum (4: BLAKE3 derive_key over everything before it)
//! ```
//!
//! Parsing is strict: one canonical encoding per link, no unknown or
//! repeated parameters, no trailing bytes, at most [`MAX_ENDPOINTS`]
//! endpoints. The checksum catches truncation and corruption; it is no
//! security feature: the pins come from whoever wrote the link, so a link
//! is only as trustworthy as where it came from.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{InviteCode, InviteSecret, SECRET_LEN};
use crate::org::check_dns_label;
use crate::{CoordinatorKey, DnsNameError, LocalId, OrgDomain, OrgPublicKey, bytes};

/// Scheme of the custom form.
pub const LINK_SCHEME: &str = "acequia";
/// Most coordinator endpoints one link carries.
pub const MAX_ENDPOINTS: usize = 4;
/// Longest text accepted as a link; a link with every field at its maximum
/// stays below it.
pub const MAX_LINK_LEN: usize = 4096;

/// The only payload layout so far.
const VERSION: &str = "1";
/// Path of both forms.
const JOIN: &str = "join";
const CHECKSUM_CONTEXT: &str = "acequia 2026-12-15 invite link checksum";
const CHECKSUM_LEN: usize = 4;
const TAG_NAME: u8 = 0;
const TAG_V4: u8 = 4;
const TAG_V6: u8 = 6;

/// A host name: a lowercase DNS name whose last label is not all digits,
/// so it never reads as an IPv4 address.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostName(String);

impl HostName {
    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for HostName {
    type Error = DnsNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let name = value
            .strip_suffix('.')
            .unwrap_or(value)
            .to_ascii_lowercase();
        if name.len() > 253 {
            return Err(DnsNameError::TooLong { len: name.len() });
        }
        for label in name.split('.') {
            check_dns_label(label)?;
        }
        let last = name.rsplit('.').next().unwrap_or_default();
        if last.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DnsNameError::LabelCharacters {
                label: last.to_owned(),
            });
        }
        Ok(Self(name))
    }
}

impl TryFrom<String> for HostName {
    type Error = DnsNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<HostName> for String {
    fn from(name: HostName) -> Self {
        name.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a coordinator endpoint is: an address, or a name the joining
/// device resolves.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum EndpointHost {
    /// A literal address.
    Ip(IpAddr),
    /// A DNS name.
    Name(HostName),
}

/// A coordinator's public control endpoint: host and UDP port.
///
/// Written `host:port`, `[v6]:port` for IPv6 addresses.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CoordinatorEndpoint {
    host: EndpointHost,
    port: NonZeroU16,
}

/// Why text is not a coordinator endpoint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseEndpointError {
    /// No `:port`, or the port is not 1 to 65535.
    #[error("an endpoint is `host:port` with a port from 1 to 65535")]
    Port,
    /// The host is neither an address nor a DNS name.
    #[error("invalid endpoint host")]
    Host(#[source] DnsNameError),
}

impl CoordinatorEndpoint {
    /// The endpoint `host`:`port`.
    #[must_use]
    pub const fn new(host: EndpointHost, port: NonZeroU16) -> Self {
        Self { host, port }
    }

    /// The host.
    #[must_use]
    pub const fn host(&self) -> &EndpointHost {
        &self.host
    }

    /// The UDP port.
    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }

    /// The socket address when the host is a literal address; names need
    /// resolving.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self.host {
            EndpointHost::Ip(ip) => Some(SocketAddr::new(ip, self.port.get())),
            EndpointHost::Name(_) => None,
        }
    }
}

impl TryFrom<SocketAddr> for CoordinatorEndpoint {
    type Error = ParseEndpointError;

    fn try_from(address: SocketAddr) -> Result<Self, Self::Error> {
        let port = NonZeroU16::new(address.port()).ok_or(ParseEndpointError::Port)?;
        Ok(Self::new(EndpointHost::Ip(address.ip()), port))
    }
}

impl FromStr for CoordinatorEndpoint {
    type Err = ParseEndpointError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if let Ok(address) = text.parse::<SocketAddr>() {
            return Self::try_from(address);
        }
        let (host, port) = text.rsplit_once(':').ok_or(ParseEndpointError::Port)?;
        let port = port
            .parse::<NonZeroU16>()
            .map_err(|_| ParseEndpointError::Port)?;
        let host = HostName::try_from(host).map_err(ParseEndpointError::Host)?;
        Ok(Self::new(EndpointHost::Name(host), port))
    }
}

impl TryFrom<String> for CoordinatorEndpoint {
    type Error = ParseEndpointError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<CoordinatorEndpoint> for String {
    fn from(endpoint: CoordinatorEndpoint) -> Self {
        endpoint.to_string()
    }
}

impl fmt::Display for CoordinatorEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            EndpointHost::Ip(ip) => SocketAddr::new(*ip, self.port.get()).fmt(f),
            EndpointHost::Name(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

/// Everything a device needs to join: the invite code, where the
/// coordinator listens, the keys to pin and the domain to show.
///
/// `Display` writes the custom form (`acequia://join?v=1&p=…`); `FromStr`
/// reads both forms. Both carry the invite secret; `Debug` does not.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct InviteLink {
    code: InviteCode,
    endpoints: Vec<CoordinatorEndpoint>,
    coordinator_key: CoordinatorKey,
    org_key: OrgPublicKey,
    domain: OrgDomain,
}

/// A link needs 1 to [`MAX_ENDPOINTS`] coordinator endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an invite link carries 1 to {MAX_ENDPOINTS} coordinator endpoints, not {count}")]
pub struct EndpointCountError {
    /// Endpoints given.
    pub count: usize,
}

/// Why text is not an invite link.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseLinkError {
    /// Longer than [`MAX_LINK_LEN`].
    #[error("the link is longer than {MAX_LINK_LEN} characters")]
    TooLong,
    /// Neither `acequia://` nor `https://`.
    #[error("not an acequia invite link")]
    Scheme,
    /// Not `acequia://join?…` or `https://<host>/join#…`.
    #[error("not an acequia join link")]
    Shape,
    /// Missing, repeated or unknown parameters.
    #[error("the link's parameters are malformed")]
    Parameters,
    /// A version this build does not read.
    #[error("the link was made by a newer acequia; update this app")]
    UnsupportedVersion,
    /// The payload is not canonical base64url.
    #[error("the link is malformed")]
    Encoding,
    /// The checksum does not match: the link was truncated or altered.
    #[error("the link is damaged or incomplete; copy it again")]
    Checksum,
    /// The payload does not follow the layout of its version.
    #[error("the link's contents are malformed")]
    Payload,
    /// The organization key is not a valid Ed25519 key.
    #[error("the link's organization key is invalid")]
    OrgKey,
    /// The domain is not a canonical DNS name.
    #[error("the link's domain is invalid")]
    Domain(#[source] DnsNameError),
    /// An endpoint host is not a canonical DNS name.
    #[error("the link's coordinator endpoint is invalid")]
    Endpoint(#[source] ParseEndpointError),
    /// No endpoint, or more than [`MAX_ENDPOINTS`].
    #[error(transparent)]
    EndpointCount(#[from] EndpointCountError),
}

impl InviteLink {
    /// A link for `code` at `endpoints`, pinning `coordinator_key` and
    /// `org_key`.
    ///
    /// # Errors
    ///
    /// [`EndpointCountError`] unless there are 1 to [`MAX_ENDPOINTS`]
    /// endpoints.
    pub fn new(
        code: InviteCode,
        endpoints: Vec<CoordinatorEndpoint>,
        coordinator_key: CoordinatorKey,
        org_key: OrgPublicKey,
        domain: OrgDomain,
    ) -> Result<Self, EndpointCountError> {
        if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
            return Err(EndpointCountError {
                count: endpoints.len(),
            });
        }
        Ok(Self {
            code,
            endpoints,
            coordinator_key,
            org_key,
            domain,
        })
    }

    /// The invite code (a secret).
    #[must_use]
    pub const fn code(&self) -> &InviteCode {
        &self.code
    }

    /// The coordinator endpoints, in the order to try them.
    #[must_use]
    pub fn endpoints(&self) -> &[CoordinatorEndpoint] {
        &self.endpoints
    }

    /// The coordinator transport key to pin.
    #[must_use]
    pub const fn coordinator_key(&self) -> CoordinatorKey {
        self.coordinator_key
    }

    /// The organization key to pin.
    #[must_use]
    pub const fn org_key(&self) -> OrgPublicKey {
        self.org_key
    }

    /// The organization domain, as the link claims it (for display: only
    /// the keys are checked).
    #[must_use]
    pub const fn domain(&self) -> &OrgDomain {
        &self.domain
    }

    /// The https form, `https://<host>/join#v=1&p=…`, for a page at `host`
    /// that hands the link to the app.
    #[must_use]
    pub fn web_uri(&self, host: &HostName) -> String {
        format!("https://{host}/{JOIN}#{}", self.parameters())
    }

    fn parameters(&self) -> String {
        let mut payload = self.payload();
        let encoded = bytes::base64url_encode(&payload);
        payload.fill(0);
        format!("v={VERSION}&p={encoded}")
    }

    fn payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(self.code.id().as_bytes());
        out.extend_from_slice(&self.code.secret().0);
        out.extend_from_slice(self.coordinator_key.as_bytes());
        out.extend_from_slice(self.org_key.as_bytes());
        push_short(&mut out, self.domain.as_str().as_bytes());
        // At most MAX_ENDPOINTS, checked by `new` and the parser.
        out.push(u8::try_from(self.endpoints.len()).unwrap_or(u8::MAX));
        for endpoint in &self.endpoints {
            match &endpoint.host {
                EndpointHost::Ip(IpAddr::V4(ip)) => {
                    out.push(TAG_V4);
                    out.extend_from_slice(&ip.octets());
                }
                EndpointHost::Ip(IpAddr::V6(ip)) => {
                    out.push(TAG_V6);
                    out.extend_from_slice(&ip.octets());
                }
                EndpointHost::Name(name) => {
                    out.push(TAG_NAME);
                    push_short(&mut out, name.as_str().as_bytes());
                }
            }
            out.extend_from_slice(&endpoint.port.get().to_be_bytes());
        }
        let checksum = checksum(&out);
        out.extend_from_slice(&checksum);
        out
    }

    fn from_payload(payload: &[u8]) -> Result<Self, ParseLinkError> {
        let (body, sum) = payload
            .split_last_chunk::<CHECKSUM_LEN>()
            .ok_or(ParseLinkError::Payload)?;
        if checksum(body) != *sum {
            return Err(ParseLinkError::Checksum);
        }
        let mut reader = Reader(body);
        let id = LocalId::from(reader.array::<16>()?);
        let secret = InviteSecret(reader.array::<SECRET_LEN>()?);
        let coordinator_key = CoordinatorKey::from(reader.array::<32>()?);
        let org_key =
            OrgPublicKey::try_from(reader.array::<32>()?).map_err(|_| ParseLinkError::OrgKey)?;
        let raw = reader.text()?;
        let domain = OrgDomain::try_from(raw).map_err(ParseLinkError::Domain)?;
        if domain.as_str() != raw {
            return Err(ParseLinkError::Payload);
        }
        let count = usize::from(reader.byte()?);
        if count == 0 || count > MAX_ENDPOINTS {
            return Err(EndpointCountError { count }.into());
        }
        let mut endpoints = Vec::with_capacity(count);
        for _ in 0..count {
            let host = match reader.byte()? {
                TAG_V4 => EndpointHost::Ip(IpAddr::V4(Ipv4Addr::from(reader.array::<4>()?))),
                TAG_V6 => EndpointHost::Ip(IpAddr::V6(Ipv6Addr::from(reader.array::<16>()?))),
                TAG_NAME => {
                    let raw = reader.text()?;
                    let name = HostName::try_from(raw).map_err(|error| {
                        ParseLinkError::Endpoint(ParseEndpointError::Host(error))
                    })?;
                    if name.as_str() != raw {
                        return Err(ParseLinkError::Payload);
                    }
                    EndpointHost::Name(name)
                }
                _ => return Err(ParseLinkError::Payload),
            };
            let port = NonZeroU16::new(u16::from_be_bytes(reader.array::<2>()?))
                .ok_or(ParseLinkError::Endpoint(ParseEndpointError::Port))?;
            endpoints.push(CoordinatorEndpoint::new(host, port));
        }
        if !reader.0.is_empty() {
            return Err(ParseLinkError::Payload);
        }
        Ok(Self::new(
            InviteCode { id, secret },
            endpoints,
            coordinator_key,
            org_key,
            domain,
        )?)
    }
}

fn push_short(out: &mut Vec<u8>, text: &[u8]) {
    // Domains and host names are at most 253 bytes (checked on creation).
    out.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(text);
}

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LEN] {
    let hash = blake3::Hasher::new_derive_key(CHECKSUM_CONTEXT)
        .update(body)
        .finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&hash.as_bytes()[..CHECKSUM_LEN]);
    out
}

/// Reads the payload front to back; every short read is a malformed
/// payload.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ParseLinkError> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(ParseLinkError::Payload)?;
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, ParseLinkError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ParseLinkError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ParseLinkError::Payload)
    }

    /// A length-prefixed ASCII string.
    fn text(&mut self) -> Result<&'a str, ParseLinkError> {
        let len = usize::from(self.byte()?);
        let text = self.take(len)?;
        std::str::from_utf8(text).map_err(|_| ParseLinkError::Payload)
    }
}

impl fmt::Display for InviteLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{LINK_SCHEME}://{JOIN}?{}", self.parameters())
    }
}

impl fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteLink")
            .field("code", &self.code)
            .field("endpoints", &self.endpoints)
            .field("coordinator_key", &self.coordinator_key)
            .field("org_key", &self.org_key)
            .field("domain", &self.domain)
            .finish()
    }
}

impl FromStr for InviteLink {
    type Err = ParseLinkError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if text.len() > MAX_LINK_LEN {
            return Err(ParseLinkError::TooLong);
        }
        let (scheme, rest) = text.split_once("://").ok_or(ParseLinkError::Scheme)?;
        let parameters = if scheme.eq_ignore_ascii_case(LINK_SCHEME) {
            rest.strip_prefix(JOIN)
                .and_then(|rest| rest.strip_prefix('?'))
                .ok_or(ParseLinkError::Shape)?
        } else if scheme.eq_ignore_ascii_case("https") {
            let (authority, path) = rest.split_once('/').ok_or(ParseLinkError::Shape)?;
            check_authority(authority)?;
            path.strip_prefix(JOIN)
                .and_then(|rest| rest.strip_prefix('#'))
                .ok_or(ParseLinkError::Shape)?
        } else {
            return Err(ParseLinkError::Scheme);
        };
        let payload = parse_parameters(parameters)?;
        let mut payload = bytes::base64url_decode(payload).ok_or(ParseLinkError::Encoding)?;
        let parsed = Self::from_payload(&payload);
        payload.fill(0);
        parsed
    }
}

/// `host` or `host:port` of the https form. The web host is not part of
/// what the link pins; it only has to be a well-formed host.
fn check_authority(authority: &str) -> Result<(), ParseLinkError> {
    let host = match authority.rsplit_once(':') {
        Some((host, port)) => {
            port.parse::<NonZeroU16>()
                .map_err(|_| ParseLinkError::Shape)?;
            host
        }
        None => authority,
    };
    HostName::try_from(host).map_err(|_| ParseLinkError::Shape)?;
    Ok(())
}

/// The payload of `v=1&p=<payload>`, parameters in any order, each once.
fn parse_parameters(text: &str) -> Result<&str, ParseLinkError> {
    let mut version = None;
    let mut payload = None;
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=').ok_or(ParseLinkError::Parameters)?;
        let slot = match key {
            "v" => &mut version,
            "p" => &mut payload,
            _ => return Err(ParseLinkError::Parameters),
        };
        if slot.replace(value).is_some() {
            return Err(ParseLinkError::Parameters);
        }
    }
    let (Some(version), Some(payload)) = (version, payload) else {
        return Err(ParseLinkError::Parameters);
    };
    if version != VERSION {
        return Err(ParseLinkError::UnsupportedVersion);
    }
    Ok(payload)
}

impl TryFrom<String> for InviteLink {
    type Error = ParseLinkError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<InviteLink> for String {
    fn from(link: InviteLink) -> Self {
        link.to_string()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::OrgSigningKey;

    fn code(seed: u8) -> InviteCode {
        InviteCode {
            id: LocalId::from([seed; 16]),
            secret: InviteSecret([seed.wrapping_add(1); SECRET_LEN]),
        }
    }

    fn link(endpoints: &[&str], domain: &str) -> InviteLink {
        InviteLink::new(
            code(3),
            endpoints.iter().map(|e| e.parse().unwrap()).collect(),
            CoordinatorKey::from([9; 32]),
            OrgSigningKey::from_secret(&[7; 32]).public_key(),
            OrgDomain::try_from(domain).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn both_forms_round_trip() {
        let link = link(
            &[
                "vpn.acme.example:7447",
                "192.0.2.10:7447",
                "[2001:db8::1]:7447",
            ],
            "acme.example",
        );
        let custom = link.to_string();
        assert!(custom.starts_with("acequia://join?v=1&p="), "{custom}");
        assert_eq!(custom.parse::<InviteLink>().unwrap(), link);
        let web = link.web_uri(&HostName::try_from("join.acme.example").unwrap());
        assert!(
            web.starts_with("https://join.acme.example/join#v=1&p="),
            "{web}"
        );
        assert_eq!(web.parse::<InviteLink>().unwrap(), link);
        // Parameters in either order; the scheme in any case.
        let payload = custom.trim_start_matches("acequia://join?v=1&p=");
        let reordered = format!("ACEQUIA://join?p={payload}&v=1");
        assert_eq!(reordered.parse::<InviteLink>().unwrap(), link);
        assert_eq!(
            format!("  {custom}\n").parse::<InviteLink>().unwrap(),
            link,
            "surrounding whitespace is ignored"
        );
    }

    #[test]
    fn a_typical_link_fits_a_small_qr_code() {
        let typical = link(&["vpn.acme.example:7447"], "acme.example").to_string();
        let web = link(&["vpn.acme.example:7447"], "acme.example")
            .web_uri(&HostName::try_from("acme.example").unwrap());
        // 138 payload bytes: 21 + 184 characters.
        assert_eq!(typical.len(), 205, "{typical}");
        assert!(web.len() <= 220, "{}", web.len());
        let two = link(
            &["vpn.acme.example:7447", "vpn2.acme.example:7447"],
            "acme.example",
        )
        .to_string();
        assert!(two.len() <= 300, "{}", two.len());
    }

    #[test]
    fn malformed_links_are_refused_with_their_reason() {
        let good = link(&["vpn.acme.example:7447"], "acme.example").to_string();
        let payload = good.trim_start_matches("acequia://join?v=1&p=");
        let cases: Vec<(String, ParseLinkError)> = vec![
            ("aq-abcd".into(), ParseLinkError::Scheme),
            (good.replacen("acequia", "ftp", 1), ParseLinkError::Scheme),
            (good.replacen("join", "leave", 1), ParseLinkError::Shape),
            (good.replacen('?', "#", 1), ParseLinkError::Shape),
            (
                good.replacen("v=1", "v=2", 1),
                ParseLinkError::UnsupportedVersion,
            ),
            (format!("{good}&x=1"), ParseLinkError::Parameters),
            (format!("{good}&v=1"), ParseLinkError::Parameters),
            ("acequia://join?v=1".into(), ParseLinkError::Parameters),
            (
                format!("acequia://join?v=1&p={payload}="),
                ParseLinkError::Encoding,
            ),
            (
                format!("acequia://join?v=1&p={}", &payload[..payload.len() - 8]),
                ParseLinkError::Checksum,
            ),
            (
                format!("https://acme.example/join?v=1&p={payload}"),
                ParseLinkError::Shape,
            ),
            (
                format!("https://under_score/join#v=1&p={payload}"),
                ParseLinkError::Shape,
            ),
            ("x".repeat(MAX_LINK_LEN + 1), ParseLinkError::TooLong),
        ];
        for (text, expected) in cases {
            assert_eq!(text.parse::<InviteLink>(), Err(expected), "{text}");
        }
    }

    #[test]
    fn a_valid_checksum_does_not_excuse_a_bad_layout() {
        let base = link(&["vpn.acme.example:7447"], "acme.example");
        let mut payload = base.payload();
        payload.truncate(payload.len() - CHECKSUM_LEN);
        // Uppercase domain: not canonical.
        let mut upper = payload.clone();
        let at = 16 + SECRET_LEN + 64 + 1;
        upper[at] = b'A';
        // Trailing byte after the endpoints.
        let mut trailing = payload.clone();
        trailing.push(0);
        // Five endpoints.
        let mut many = payload.clone();
        let count_at = at + "acme.example".len();
        many[count_at] = 5;
        // Port zero.
        let mut zero = payload.clone();
        let len = zero.len();
        zero[len - 2..].fill(0);
        for (mut body, expected) in [
            (upper, ParseLinkError::Payload),
            (trailing, ParseLinkError::Payload),
            (
                many,
                ParseLinkError::EndpointCount(EndpointCountError { count: 5 }),
            ),
            (zero, ParseLinkError::Endpoint(ParseEndpointError::Port)),
        ] {
            let sum = checksum(&body);
            body.extend_from_slice(&sum);
            assert_eq!(InviteLink::from_payload(&body), Err(expected));
        }
    }

    #[test]
    fn debug_hides_the_secret_but_display_carries_it() {
        let link = link(&["vpn.acme.example:7447"], "acme.example");
        let secret = bytes::base64url_encode(&link.code.secret().0);
        let debug = format!("{link:?}");
        assert!(!debug.contains(&link.code.to_string()));
        assert!(!debug.contains(&secret[..12]));
        assert!(debug.contains("acme.example"));
        assert_eq!(
            link.to_string().parse::<InviteLink>().unwrap().code(),
            link.code()
        );
    }

    #[test]
    fn endpoints_parse_and_print() {
        for text in [
            "vpn.acme.example:7447",
            "192.0.2.1:1",
            "[2001:db8::1]:65535",
        ] {
            let endpoint: CoordinatorEndpoint = text.parse().unwrap();
            assert_eq!(endpoint.to_string(), text);
        }
        assert_eq!(
            "VPN.Acme.Example.:7447"
                .parse::<CoordinatorEndpoint>()
                .unwrap()
                .to_string(),
            "vpn.acme.example:7447"
        );
        for bad in [
            "vpn.acme.example",
            "vpn:0",
            "vpn:70000",
            "10.0.0.300:1",
            "-a:1",
            ":7447",
        ] {
            assert!(bad.parse::<CoordinatorEndpoint>().is_err(), "{bad}");
        }
        assert!(
            InviteLink::new(
                code(1),
                Vec::new(),
                CoordinatorKey::from([0; 32]),
                OrgSigningKey::from_secret(&[1; 32]).public_key(),
                OrgDomain::try_from("a.example").unwrap(),
            )
            .is_err()
        );
    }

    fn label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,12}[a-z0-9]"
    }

    fn domain() -> impl Strategy<Value = OrgDomain> {
        proptest::collection::vec(label(), 1..4)
            .prop_map(|labels| OrgDomain::try_from(labels.join(".").as_str()).unwrap())
    }

    fn endpoint() -> impl Strategy<Value = CoordinatorEndpoint> {
        let host = prop_oneof![
            any::<[u8; 4]>().prop_map(|o| EndpointHost::Ip(IpAddr::from(o))),
            any::<[u8; 16]>().prop_map(|o| EndpointHost::Ip(IpAddr::from(o))),
            domain().prop_map(|d| EndpointHost::Name(HostName::try_from(d.as_str()).unwrap())),
        ];
        (host, 1u16..)
            .prop_map(|(host, port)| CoordinatorEndpoint::new(host, NonZeroU16::new(port).unwrap()))
    }

    fn any_link() -> impl Strategy<Value = InviteLink> {
        (
            any::<[u8; 16]>(),
            any::<[u8; SECRET_LEN]>(),
            proptest::collection::vec(endpoint(), 1..=MAX_ENDPOINTS),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            domain(),
        )
            .prop_map(|(id, secret, endpoints, coordinator, org, domain)| {
                InviteLink::new(
                    InviteCode {
                        id: LocalId::from(id),
                        secret: InviteSecret(secret),
                    },
                    endpoints,
                    CoordinatorKey::from(coordinator),
                    OrgSigningKey::from_secret(&org).public_key(),
                    domain,
                )
                .unwrap()
            })
    }

    proptest! {
        #[test]
        fn every_link_round_trips(link in any_link(), host in domain()) {
            prop_assert_eq!(link.to_string().parse::<InviteLink>().unwrap(), link.clone());
            let host = HostName::try_from(host.as_str()).unwrap();
            prop_assert_eq!(link.web_uri(&host).parse::<InviteLink>().unwrap(), link.clone());
            for endpoint in link.endpoints() {
                prop_assert_eq!(&endpoint.to_string().parse::<CoordinatorEndpoint>().unwrap(), endpoint);
            }
        }

        #[test]
        fn any_changed_payload_character_is_caught(link in any_link(), at in any::<prop::sample::Index>(), digit in 0u8..64) {
            let text = link.to_string();
            let start = "acequia://join?v=1&p=".len();
            let at = start + at.index(text.len() - start);
            let mut bytes = text.into_bytes();
            let replacement = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[usize::from(digit)];
            prop_assume!(bytes[at] != replacement);
            bytes[at] = replacement;
            let changed = String::from_utf8(bytes).unwrap();
            prop_assert!(changed.parse::<InviteLink>().is_err());
        }

        #[test]
        fn arbitrary_text_never_panics(text in ".{0,600}") {
            let _ = text.parse::<InviteLink>();
            let _ = format!("acequia://join?v=1&p={text}").parse::<InviteLink>();
        }

        #[test]
        fn arbitrary_payloads_never_panic(payload in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = InviteLink::from_payload(&payload);
            let text = format!("acequia://join?v=1&p={}", bytes::base64url_encode(&payload));
            let _ = text.parse::<InviteLink>();
        }
    }
}
