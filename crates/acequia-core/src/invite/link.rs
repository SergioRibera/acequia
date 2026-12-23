//! Invite links (design/invites.md): one URL carrying everything a device
//! needs to join, so nobody types an address, a key or a code.
//!
//! Parameters, written in this order:
//!
//! | Key | Content |
//! |---|---|
//! | `v` | format version, `1` |
//! | `n` | organization display name (optional, at most 64 bytes, percent-encoded) |
//! | `d` | organization domain |
//! | `ok` | organization key, 32 bytes as lowercase base32 (52 characters) |
//! | `c` | coordinator `host[:port]` (port 7447 omitted), 1 or 2 of them |
//! | `ck` | coordinator transport key, base32 as `ok` |
//! | `i` | invite code without `aq-` and dashes (64 base32 characters) |
//! | `s` | the organization's signature of all of the above (optional, 103 base32 characters) |
//!
//! Two spellings carry the same parameters: `acequia://join?…` (the scheme
//! the app registers) and `https://<host>/invite#…`, with the parameters in
//! the fragment, which browsers never send to the web server. The host is
//! the coordinator's `[invite] web_host`.
//!
//! Parsing accepts any order, ignores unknown keys (so version 1 can gain
//! optional fields), refuses a repeated key other than `c` and a version it
//! does not know, and checks the code's checksum before anything else uses
//! the link. The checksum catches damage, not forgery: a link is only as
//! trustworthy as where it came from, and what it pins (`ok`, `ck`) is what
//! joining verifies.
//!
//! The signature (`s`) is by the key in `ok`, over the parameters above in
//! canonical order: a link whose coordinator, domain, name or code was
//! changed is refused before anyone is contacted. It says nothing about who
//! `ok` belongs to (whoever makes a link of their own signs it with their
//! own key), and links without one are read, since coordinators before it
//! made them. It covers exactly the parameters in this table: later
//! optional ones are outside it, so this reader keeps accepting them.

use std::fmt::{self, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{InviteCode, PREFIX, ParseInviteError};
use crate::org::check_dns_label;
use crate::{
    CoordinatorKey, DnsNameError, OrgDomain, OrgPublicKey, OrgSignature, OrgSigningKey, bytes,
};

/// Scheme of the custom spelling.
pub const LINK_SCHEME: &str = "acequia";
/// Most coordinators one link carries; a node learns the others after
/// joining.
pub const MAX_COORDINATORS: usize = 2;
/// Longest text accepted as a link.
pub const MAX_LINK_LEN: usize = 4096;
/// Longest link written into a QR code (version 16 at error correction M).
pub const MAX_QR_LEN: usize = 450;
/// Path of the https spelling's page on the web host.
const WEB_PATH: &str = "invite";
/// The coordinators' default UDP port, left out of links.
pub const DEFAULT_COORDINATOR_PORT: u16 = 7447;

/// The format version this build writes and reads.
const VERSION: &str = "1";
/// Base32 characters of a 32-byte key.
const KEY_DIGITS: usize = 52;
/// Base32 characters of a signature.
const SIGNATURE_DIGITS: usize = 103;
/// What a link's signature covers starts with this, so no signature made
/// for something else passes for a link's.
const SIGNATURE_CONTEXT: &str = "acequia 2026-12-22 join link\0";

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

/// An organization's display name, as its admins chose it: 1 to 64 bytes
/// of UTF-8 without control characters. A claim of whoever wrote the link,
/// never verified.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OrgName(String);

/// The text is not an organization display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an organization name is 1 to 64 bytes without control characters")]
pub struct OrgNameError;

impl OrgName {
    /// Longest name, in bytes.
    pub const MAX_LEN: usize = 64;

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for OrgName {
    type Error = OrgNameError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let name = name.trim();
        let valid =
            (1..=Self::MAX_LEN).contains(&name.len()) && !name.chars().any(char::is_control);
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(OrgNameError)
        }
    }
}

impl TryFrom<&str> for OrgName {
    type Error = OrgNameError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::try_from(name.to_owned())
    }
}

impl From<OrgName> for String {
    fn from(name: OrgName) -> Self {
        name.0
    }
}

impl fmt::Display for OrgName {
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
/// Written `host:port`, `[v6]:port` for IPv6 addresses; parsing takes the
/// port as optional ([`DEFAULT_COORDINATOR_PORT`]).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CoordinatorEndpoint {
    host: EndpointHost,
    port: NonZeroU16,
}

/// Why text is not a coordinator endpoint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseEndpointError {
    /// The port is not 1 to 65535, or a bracketed host is no IPv6 address.
    #[error("an endpoint is `host[:port]` with a port from 1 to 65535")]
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

    /// `host[:port]` as links write it: the default port left out.
    fn write_short(&self, out: &mut String) {
        match &self.host {
            EndpointHost::Ip(IpAddr::V6(ip)) => {
                let _ = write!(out, "[{ip}]");
            }
            EndpointHost::Ip(IpAddr::V4(ip)) => {
                let _ = write!(out, "{ip}");
            }
            EndpointHost::Name(name) => out.push_str(name.as_str()),
        }
        if self.port.get() != DEFAULT_COORDINATOR_PORT {
            let _ = write!(out, ":{}", self.port);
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
        let default_port =
            NonZeroU16::new(DEFAULT_COORDINATOR_PORT).ok_or(ParseEndpointError::Port)?;
        // `[v6]` without a port.
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            let ip = inner
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| ParseEndpointError::Port)?;
            return Ok(Self::new(EndpointHost::Ip(IpAddr::V6(ip)), default_port));
        }
        if let Ok(ip) = text.parse::<std::net::Ipv4Addr>() {
            return Ok(Self::new(EndpointHost::Ip(IpAddr::V4(ip)), default_port));
        }
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<NonZeroU16>()
                    .map_err(|_| ParseEndpointError::Port)?,
            ),
            None => (text, default_port),
        };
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
/// coordinators listen, the keys to pin and the organization to show.
///
/// `Display` writes the custom spelling, [`InviteLink::web_uri`] the https
/// one; `FromStr` reads both. Both carry the invite secret; `Debug` shows
/// the invite id only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct InviteLink {
    name: Option<OrgName>,
    domain: OrgDomain,
    org_key: OrgPublicKey,
    coordinators: Vec<CoordinatorEndpoint>,
    coordinator_key: CoordinatorKey,
    code: InviteCode,
    signature: Option<OrgSignature>,
}

/// A link carries 1 to [`MAX_COORDINATORS`] coordinators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an invite link carries 1 to {MAX_COORDINATORS} coordinators, not {count}")]
pub struct CoordinatorCountError {
    /// Coordinators given.
    pub count: usize,
}

/// The key given to sign a link is not the one the link pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a link is signed with the organization key it pins, not another")]
pub struct WrongLinkKeyError;

/// Which pinned key a field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKey {
    /// `ok`, the organization key.
    Organization,
    /// `ck`, the coordinator transport key.
    Coordinator,
}

/// Why text is not an invite link. Every variant but
/// [`ParseLinkError::UnsupportedVersion`] means a damaged or foreign link
/// (design/invites.md E07); that one means a newer format (E08).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseLinkError {
    /// Longer than [`MAX_LINK_LEN`].
    #[error("the link is longer than {MAX_LINK_LEN} characters")]
    TooLong,
    /// Neither `acequia://` nor `https://`.
    #[error("not an acequia invite link")]
    Scheme,
    /// Not `acequia://join?…` or `https://<host>/invite#…`.
    #[error("not an acequia join link")]
    Shape,
    /// A required parameter is missing, one other than `c` is repeated,
    /// or a value is not percent-encoded UTF-8.
    #[error("the link's parameters are malformed")]
    Parameters,
    /// A version this build does not read.
    #[error("the link was made by a newer acequia; update this app")]
    UnsupportedVersion,
    /// The organization name is invalid.
    #[error("the link's organization name is invalid")]
    Name(#[source] OrgNameError),
    /// The domain is not a DNS name.
    #[error("the link's domain is invalid")]
    Domain(#[source] DnsNameError),
    /// A key is not 52 base32 digits, or `ok` is no Ed25519 key.
    #[error("the link's {0:?} key is invalid")]
    Key(LinkKey),
    /// A coordinator is not `host[:port]`.
    #[error("the link's coordinator is invalid")]
    Coordinator(#[source] ParseEndpointError),
    /// No coordinator, or more than [`MAX_COORDINATORS`].
    #[error(transparent)]
    CoordinatorCount(#[from] CoordinatorCountError),
    /// The code is malformed or its checksum does not match: the link was
    /// truncated or altered.
    #[error("the link is damaged or incomplete; copy it again")]
    Code(#[source] ParseInviteError),
    /// The organization's signature is malformed or does not match: some
    /// parameter was changed after the link was made.
    #[error("the link was altered after it was made; ask for it again")]
    Signature,
}

impl ParseLinkError {
    /// Whether the link is from a newer format (design/invites.md E08)
    /// rather than damaged (E07).
    #[must_use]
    pub const fn is_newer_version(&self) -> bool {
        matches!(self, Self::UnsupportedVersion)
    }
}

impl InviteLink {
    /// A link for `code`, joining `domain` (named `name`) through
    /// `coordinators` and pinning `org_key` and `coordinator_key`.
    ///
    /// # Errors
    ///
    /// [`CoordinatorCountError`] unless there are 1 to
    /// [`MAX_COORDINATORS`] coordinators.
    pub fn new(
        code: InviteCode,
        name: Option<OrgName>,
        domain: OrgDomain,
        org_key: OrgPublicKey,
        coordinators: Vec<CoordinatorEndpoint>,
        coordinator_key: CoordinatorKey,
    ) -> Result<Self, CoordinatorCountError> {
        if coordinators.is_empty() || coordinators.len() > MAX_COORDINATORS {
            return Err(CoordinatorCountError {
                count: coordinators.len(),
            });
        }
        Ok(Self {
            name,
            domain,
            org_key,
            coordinators,
            coordinator_key,
            code,
            signature: None,
        })
    }

    /// The link signed by its organization.
    ///
    /// # Errors
    ///
    /// [`WrongLinkKeyError`] when `key` is not the key the link pins.
    pub fn signed(mut self, key: &OrgSigningKey) -> Result<Self, WrongLinkKeyError> {
        self.signature = Some(sign(key, self.org_key, &self.unsigned_parameters())?);
        Ok(self)
    }

    /// Whether the link carries its organization's signature, which
    /// reading it verified.
    #[must_use]
    pub const fn is_signed(&self) -> bool {
        self.signature.is_some()
    }

    /// The invite code (a secret).
    #[must_use]
    pub const fn code(&self) -> &InviteCode {
        &self.code
    }

    /// The organization's display name, as the link claims it.
    #[must_use]
    pub const fn name(&self) -> Option<&OrgName> {
        self.name.as_ref()
    }

    /// The organization domain, as the link claims it.
    #[must_use]
    pub const fn domain(&self) -> &OrgDomain {
        &self.domain
    }

    /// The organization key to pin.
    #[must_use]
    pub const fn org_key(&self) -> OrgPublicKey {
        self.org_key
    }

    /// The coordinators, in the order to try them.
    #[must_use]
    pub fn coordinators(&self) -> &[CoordinatorEndpoint] {
        &self.coordinators
    }

    /// The coordinator transport key to pin.
    #[must_use]
    pub const fn coordinator_key(&self) -> CoordinatorKey {
        self.coordinator_key
    }

    /// The https spelling, `https://<host>/invite#v=1&…`, which the QR
    /// code and the share sheet carry.
    #[must_use]
    pub fn web_uri(&self, host: &HostName) -> String {
        format!("https://{host}/{WEB_PATH}#{}", self.parameters())
    }

    /// Whether the https spelling at `host` fits a QR code of the size the
    /// design allows ([`MAX_QR_LEN`]).
    #[must_use]
    pub fn fits_qr(&self, host: &HostName) -> bool {
        self.web_uri(host).len() <= MAX_QR_LEN
    }

    /// The parameters in canonical order.
    fn parameters(&self) -> String {
        with_signature(self.unsigned_parameters(), self.signature.as_ref())
    }

    /// What the signature covers.
    fn unsigned_parameters(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = write!(out, "v={VERSION}");
        if let Some(name) = &self.name {
            out.push_str("&n=");
            percent_encode(&mut out, name.as_str());
        }
        let _ = write!(
            out,
            "&d={}&ok={}",
            self.domain,
            bytes::base32_encode(self.org_key.as_bytes())
        );
        for coordinator in &self.coordinators {
            out.push_str("&c=");
            coordinator.write_short(&mut out);
        }
        let _ = write!(
            out,
            "&ck={}&i=",
            bytes::base32_encode(self.coordinator_key.as_bytes())
        );
        let code = self.code.to_string();
        out.extend(
            code.get(PREFIX.len()..)
                .unwrap_or_default()
                .chars()
                .filter(|c| *c != '-'),
        );
        out
    }

    fn from_parameters(text: &str) -> Result<Self, ParseLinkError> {
        let raw = Raw::parse(text)?;
        // The code first: a damaged link is reported as such before
        // anything else is read from it.
        let code = format!(
            "{PREFIX}{}",
            raw.code.as_deref().ok_or(ParseLinkError::Parameters)?
        )
        .parse::<InviteCode>()
        .map_err(ParseLinkError::Code)?;
        let signature = raw.signature()?;
        let common = raw.common()?;
        let mut link = Self::new(
            code,
            common.name,
            common.domain,
            common.org_key,
            common.coordinators,
            common.coordinator_key,
        )?;
        check_signature(link.org_key, &link.unsigned_parameters(), signature)?;
        link.signature = signature;
        Ok(link)
    }
}

/// The parameters of a link as text, each once (`c` up to the maximum
/// plus one), the version checked.
struct Raw {
    name: Option<String>,
    domain: Option<String>,
    org_key: Option<String>,
    coordinators: Vec<String>,
    coordinator_key: Option<String>,
    code: Option<String>,
    signature: Option<String>,
}

/// What every join link carries besides an invite code.
struct Common {
    name: Option<OrgName>,
    domain: OrgDomain,
    org_key: OrgPublicKey,
    coordinators: Vec<CoordinatorEndpoint>,
    coordinator_key: CoordinatorKey,
}

impl Raw {
    fn parse(text: &str) -> Result<Self, ParseLinkError> {
        let mut version = None;
        let mut raw = Self {
            name: None,
            domain: None,
            org_key: None,
            coordinators: Vec::new(),
            coordinator_key: None,
            code: None,
            signature: None,
        };
        for pair in text.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(value).ok_or(ParseLinkError::Parameters)?;
            let slot = match key {
                "v" => &mut version,
                "n" => &mut raw.name,
                "d" => &mut raw.domain,
                "ok" => &mut raw.org_key,
                "ck" => &mut raw.coordinator_key,
                "i" => &mut raw.code,
                "s" => &mut raw.signature,
                "c" => {
                    if raw.coordinators.len() > MAX_COORDINATORS {
                        return Err(CoordinatorCountError {
                            count: raw.coordinators.len() + 1,
                        }
                        .into());
                    }
                    raw.coordinators.push(value);
                    continue;
                }
                // Optional fields of later revisions of version 1.
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(ParseLinkError::Parameters);
            }
        }
        if version.ok_or(ParseLinkError::Parameters)? != VERSION {
            return Err(ParseLinkError::UnsupportedVersion);
        }
        Ok(raw)
    }

    fn signature(&self) -> Result<Option<OrgSignature>, ParseLinkError> {
        let Some(text) = &self.signature else {
            return Ok(None);
        };
        if text.len() != SIGNATURE_DIGITS {
            return Err(ParseLinkError::Signature);
        }
        bytes::base32_decode(text)
            .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
            .map(|bytes| Some(OrgSignature::from_bytes(bytes)))
            .ok_or(ParseLinkError::Signature)
    }

    fn common(self) -> Result<Common, ParseLinkError> {
        let name = self
            .name
            .map(OrgName::try_from)
            .transpose()
            .map_err(ParseLinkError::Name)?;
        let domain = OrgDomain::try_from(self.domain.ok_or(ParseLinkError::Parameters)?)
            .map_err(ParseLinkError::Domain)?;
        let org_key = OrgPublicKey::try_from(key(self.org_key.as_deref(), LinkKey::Organization)?)
            .map_err(|_| ParseLinkError::Key(LinkKey::Organization))?;
        let coordinator_key =
            CoordinatorKey::from(key(self.coordinator_key.as_deref(), LinkKey::Coordinator)?);
        if self.coordinators.is_empty() || self.coordinators.len() > MAX_COORDINATORS {
            return Err(CoordinatorCountError {
                count: self.coordinators.len(),
            }
            .into());
        }
        let coordinators = self
            .coordinators
            .iter()
            .map(|text| text.parse().map_err(ParseLinkError::Coordinator))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Common {
            name,
            domain,
            org_key,
            coordinators,
            coordinator_key,
        })
    }
}

/// A public link to join an organization that lets devices join without
/// an invite (open enrollment or a provider login): the parameters of an
/// [`InviteLink`] without the code, so it is no secret. Its https spelling
/// is `https://<host>/invite#v=1&…`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OpenLink {
    name: Option<OrgName>,
    domain: OrgDomain,
    org_key: OrgPublicKey,
    coordinators: Vec<CoordinatorEndpoint>,
    coordinator_key: CoordinatorKey,
    signature: Option<OrgSignature>,
}

impl OpenLink {
    /// A link joining `domain` (named `name`) through `coordinators` and
    /// pinning `org_key` and `coordinator_key`.
    ///
    /// # Errors
    ///
    /// [`CoordinatorCountError`] unless there are 1 to
    /// [`MAX_COORDINATORS`] coordinators.
    pub fn new(
        name: Option<OrgName>,
        domain: OrgDomain,
        org_key: OrgPublicKey,
        coordinators: Vec<CoordinatorEndpoint>,
        coordinator_key: CoordinatorKey,
    ) -> Result<Self, CoordinatorCountError> {
        if coordinators.is_empty() || coordinators.len() > MAX_COORDINATORS {
            return Err(CoordinatorCountError {
                count: coordinators.len(),
            });
        }
        Ok(Self {
            name,
            domain,
            org_key,
            coordinators,
            coordinator_key,
            signature: None,
        })
    }

    /// The link signed by its organization.
    ///
    /// # Errors
    ///
    /// [`WrongLinkKeyError`] when `key` is not the key the link pins.
    pub fn signed(mut self, key: &OrgSigningKey) -> Result<Self, WrongLinkKeyError> {
        self.signature = Some(sign(key, self.org_key, &self.unsigned_parameters())?);
        Ok(self)
    }

    /// Whether the link carries its organization's signature, which
    /// reading it verified.
    #[must_use]
    pub const fn is_signed(&self) -> bool {
        self.signature.is_some()
    }

    /// The organization's display name, as the link claims it.
    #[must_use]
    pub const fn name(&self) -> Option<&OrgName> {
        self.name.as_ref()
    }

    /// The organization domain, as the link claims it.
    #[must_use]
    pub const fn domain(&self) -> &OrgDomain {
        &self.domain
    }

    /// The organization key to pin.
    #[must_use]
    pub const fn org_key(&self) -> OrgPublicKey {
        self.org_key
    }

    /// The coordinators, in the order to try them.
    #[must_use]
    pub fn coordinators(&self) -> &[CoordinatorEndpoint] {
        &self.coordinators
    }

    /// The coordinator transport key to pin.
    #[must_use]
    pub const fn coordinator_key(&self) -> CoordinatorKey {
        self.coordinator_key
    }

    /// The https spelling, `https://<host>/invite#v=1&…`.
    #[must_use]
    pub fn web_uri(&self, host: &HostName) -> String {
        format!("https://{host}/{WEB_PATH}#{}", self.parameters())
    }

    fn parameters(&self) -> String {
        with_signature(self.unsigned_parameters(), self.signature.as_ref())
    }

    /// What the signature covers.
    fn unsigned_parameters(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = write!(out, "v={VERSION}");
        if let Some(name) = &self.name {
            out.push_str("&n=");
            percent_encode(&mut out, name.as_str());
        }
        let _ = write!(
            out,
            "&d={}&ok={}",
            self.domain,
            bytes::base32_encode(self.org_key.as_bytes())
        );
        for coordinator in &self.coordinators {
            out.push_str("&c=");
            coordinator.write_short(&mut out);
        }
        let _ = write!(
            out,
            "&ck={}",
            bytes::base32_encode(self.coordinator_key.as_bytes())
        );
        out
    }
}

impl fmt::Display for OpenLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{LINK_SCHEME}://join?{}", self.parameters())
    }
}

impl fmt::Debug for OpenLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenLink")
            .field("name", &self.name)
            .field("domain", &self.domain)
            .field("org_key", &self.org_key)
            .field("coordinators", &self.coordinators)
            .field("coordinator_key", &self.coordinator_key)
            .field("signature", &self.signature)
            .finish()
    }
}

impl FromStr for OpenLink {
    type Err = ParseLinkError;

    /// Reads both spellings; a link carrying an invite code is not an open
    /// link ([`ParseLinkError::Shape`]).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let raw = Raw::parse(link_parameters(text)?)?;
        if raw.code.is_some() {
            return Err(ParseLinkError::Shape);
        }
        let signature = raw.signature()?;
        let common = raw.common()?;
        let mut link = Self::new(
            common.name,
            common.domain,
            common.org_key,
            common.coordinators,
            common.coordinator_key,
        )?;
        check_signature(link.org_key, &link.unsigned_parameters(), signature)?;
        link.signature = signature;
        Ok(link)
    }
}

impl TryFrom<String> for OpenLink {
    type Error = ParseLinkError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<OpenLink> for String {
    fn from(link: OpenLink) -> Self {
        link.to_string()
    }
}

/// An invite link or an open link, told apart by whether it carries a
/// code.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum JoinLink {
    /// With an invite code.
    Invite(InviteLink),
    /// Without one.
    Open(OpenLink),
}

impl FromStr for JoinLink {
    type Err = ParseLinkError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let raw = Raw::parse(link_parameters(text)?)?;
        if raw.code.is_some() {
            text.parse().map(Self::Invite)
        } else {
            text.parse().map(Self::Open)
        }
    }
}

/// The parameters of either spelling of a join link: the query of
/// `acequia://join?…` or the fragment of `https://<host>/invite#…`.
fn link_parameters(text: &str) -> Result<&str, ParseLinkError> {
    let text = text.trim();
    if text.len() > MAX_LINK_LEN {
        return Err(ParseLinkError::TooLong);
    }
    let (scheme, rest) = text.split_once("://").ok_or(ParseLinkError::Scheme)?;
    if scheme.eq_ignore_ascii_case(LINK_SCHEME) {
        let (path, query) = rest.split_once('?').ok_or(ParseLinkError::Shape)?;
        if !path.trim_end_matches('/').eq_ignore_ascii_case("join") || query.contains('#') {
            return Err(ParseLinkError::Shape);
        }
        Ok(query)
    } else if scheme.eq_ignore_ascii_case("https") {
        let (before, fragment) = rest.split_once('#').ok_or(ParseLinkError::Shape)?;
        let (authority, path) = before.split_once('/').ok_or(ParseLinkError::Shape)?;
        if path != WEB_PATH {
            return Err(ParseLinkError::Shape);
        }
        check_authority(authority)?;
        Ok(fragment)
    } else {
        Err(ParseLinkError::Scheme)
    }
}

/// Open links: both spellings round-trip, and a code makes a link an
/// invite.
#[cfg(test)]
mod open_tests {
    use super::*;

    #[test]
    fn open_links_round_trip_and_differ_from_invites() {
        let link = OpenLink::new(
            Some(OrgName::try_from("Acme".to_owned()).unwrap()),
            OrgDomain::try_from("acme.example").unwrap(),
            crate::OrgSigningKey::generate().unwrap().public_key(),
            vec!["vpn.acme.example".parse().unwrap()],
            CoordinatorKey::from([7; 32]),
        )
        .unwrap();
        let host = HostName::try_from("join.acme.example").unwrap();
        let web = link.web_uri(&host);
        assert!(
            web.starts_with("https://join.acme.example/invite#v=1&n=Acme"),
            "{web}"
        );
        assert!(!web.contains("&i="));
        assert_eq!(web.parse::<OpenLink>().unwrap(), link);
        assert_eq!(link.to_string().parse::<OpenLink>().unwrap(), link);
        assert_eq!(
            web.parse::<JoinLink>().unwrap(),
            JoinLink::Open(link.clone())
        );
        // Only `/invite` on the web host: the root spelling is refused.
        for old in [
            format!("https://join.acme.example/#{}", link.parameters()),
            format!("https://join.acme.example#{}", link.parameters()),
        ] {
            assert_eq!(old.parse::<OpenLink>(), Err(ParseLinkError::Shape));
            assert_eq!(old.parse::<JoinLink>(), Err(ParseLinkError::Shape));
        }
        // An invite link is not an open one.
        let code = InviteCode {
            id: crate::LocalId::from([3; 16]),
            secret: super::super::InviteSecret([4; super::super::SECRET_LEN]),
        };
        let invite = InviteLink::new(
            code,
            None,
            link.domain().clone(),
            link.org_key(),
            link.coordinators().to_vec(),
            link.coordinator_key(),
        )
        .unwrap();
        assert_eq!(
            invite.to_string().parse::<OpenLink>(),
            Err(ParseLinkError::Shape)
        );
        assert!(matches!(
            invite.web_uri(&host).parse::<JoinLink>(),
            Ok(JoinLink::Invite(_))
        ));
    }
}

/// The signature of a link's `parameters`, by the key it pins.
fn sign(
    key: &OrgSigningKey,
    pinned: OrgPublicKey,
    parameters: &str,
) -> Result<OrgSignature, WrongLinkKeyError> {
    if key.public_key() != pinned {
        return Err(WrongLinkKeyError);
    }
    Ok(key.sign(format!("{SIGNATURE_CONTEXT}{parameters}").as_bytes()))
}

/// Refuses a signature that is not `key`'s over `parameters`; a link
/// without one passes.
fn check_signature(
    key: OrgPublicKey,
    parameters: &str,
    signature: Option<OrgSignature>,
) -> Result<(), ParseLinkError> {
    let Some(signature) = signature else {
        return Ok(());
    };
    let message = format!("{SIGNATURE_CONTEXT}{parameters}");
    if key.verify(message.as_bytes(), &signature) {
        Ok(())
    } else {
        Err(ParseLinkError::Signature)
    }
}

fn with_signature(mut parameters: String, signature: Option<&OrgSignature>) -> String {
    if let Some(signature) = signature {
        parameters.push_str("&s=");
        parameters.push_str(&bytes::base32_encode(signature.as_bytes()));
    }
    parameters
}

/// A 32-byte key from 52 base32 digits.
fn key(text: Option<&str>, which: LinkKey) -> Result<[u8; 32], ParseLinkError> {
    let text = text.ok_or(ParseLinkError::Parameters)?;
    if text.len() != KEY_DIGITS {
        return Err(ParseLinkError::Key(which));
    }
    bytes::base32_decode(text)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(ParseLinkError::Key(which))
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn percent_encode(out: &mut String, text: &str) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// Decodes `%XX` escapes (and `+` as a space, as forms write it); `None`
/// for a broken escape or bytes that are not UTF-8.
fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                out.push(u8::try_from(high * 16 + low).ok()?);
            }
            b'+' => out.push(b' '),
            other => out.push(other),
        }
    }
    String::from_utf8(out).ok()
}

impl fmt::Display for InviteLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{LINK_SCHEME}://join?{}", self.parameters())
    }
}

impl fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteLink")
            .field("name", &self.name)
            .field("domain", &self.domain)
            .field("org_key", &self.org_key)
            .field("coordinators", &self.coordinators)
            .field("coordinator_key", &self.coordinator_key)
            .field("signature", &self.signature)
            .field("code", &self.code)
            .finish()
    }
}

impl FromStr for InviteLink {
    type Err = ParseLinkError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_parameters(link_parameters(text)?)
    }
}

/// `host` or `host:port` of the https spelling. The web host is not part
/// of what the link pins; it only has to be a well-formed host.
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

    use super::super::{InviteSecret, SECRET_LEN};
    use super::*;
    use crate::{LocalId, OrgSigningKey};

    fn code(seed: u8) -> InviteCode {
        InviteCode {
            id: LocalId::from([seed; 16]),
            secret: InviteSecret([seed.wrapping_add(1); SECRET_LEN]),
        }
    }

    fn link(name: Option<&str>, coordinators: &[&str]) -> InviteLink {
        InviteLink::new(
            code(3),
            name.map(|n| OrgName::try_from(n).unwrap()),
            OrgDomain::try_from("acme.example").unwrap(),
            OrgSigningKey::from_secret(&[7; 32]).public_key(),
            coordinators.iter().map(|e| e.parse().unwrap()).collect(),
            CoordinatorKey::from([9; 32]),
        )
        .unwrap()
    }

    fn host() -> HostName {
        HostName::try_from("join.acequia.dev").unwrap()
    }

    #[test]
    fn both_spellings_round_trip_in_canonical_order() {
        let link = link(
            Some("Acme Ñandú"),
            &["coord-1.acme.example", "[2001:db8::1]:9000"],
        );
        let custom = link.to_string();
        assert!(
            custom.starts_with("acequia://join?v=1&n=Acme%20%C3%91and%C3%BA&d=acme.example&ok="),
            "{custom}"
        );
        assert!(custom.contains("&c=coord-1.acme.example&c=[2001:db8::1]:9000&ck="));
        let i = custom.rsplit_once("&i=").unwrap().1;
        assert_eq!(i.len(), 64);
        assert_eq!(custom.parse::<InviteLink>().unwrap(), link);
        let web = link.web_uri(&host());
        assert!(
            web.starts_with("https://join.acequia.dev/invite#v=1&n="),
            "{web}"
        );
        assert_eq!(web.parse::<InviteLink>().unwrap(), link);
        assert_eq!(link.name().unwrap().as_str(), "Acme Ñandú");
        assert_eq!(
            link.coordinators()[0].port().get(),
            DEFAULT_COORDINATOR_PORT
        );
    }

    #[test]
    fn parsing_takes_any_order_ignores_unknown_keys_and_whitespace() {
        let link = link(None, &["coord.acme.example"]);
        let custom = link.to_string();
        let params = custom.trim_start_matches("acequia://join?");
        let mut pairs: Vec<&str> = params.split('&').collect();
        pairs.reverse();
        pairs.push("future=whatever");
        let reordered = format!("ACEQUIA://join?{}", pairs.join("&"));
        assert_eq!(reordered.parse::<InviteLink>().unwrap(), link);
        assert_eq!(format!("  {custom}\n").parse::<InviteLink>().unwrap(), link);
        let ported = format!("https://join.acme.example:8443/invite#{params}");
        assert_eq!(ported.parse::<InviteLink>().unwrap(), link);
    }

    #[test]
    fn a_signed_link_is_refused_once_anything_in_it_changes() {
        let key = OrgSigningKey::from_secret(&[7; 32]);
        let plain = link(Some("Acme"), &["coord-1.acme.example"]);
        assert!(!plain.is_signed());
        assert!(!plain.to_string().parse::<InviteLink>().unwrap().is_signed());
        let signed = plain.clone().signed(&key).unwrap();
        let text = signed.to_string();
        assert_eq!(
            text,
            format!("{plain}&s={}", text.rsplit_once("&s=").unwrap().1)
        );
        assert_eq!(text.parse::<InviteLink>().unwrap(), signed);
        assert!(text.parse::<InviteLink>().unwrap().is_signed());
        assert_eq!(
            signed.web_uri(&host()).parse::<InviteLink>().unwrap(),
            signed
        );

        // Order and parameters of later versions do not matter.
        let mut pairs: Vec<&str> = text
            .trim_start_matches("acequia://join?")
            .split('&')
            .collect();
        pairs.reverse();
        let reordered = format!("acequia://join?{}&later=1", pairs.join("&"));
        assert_eq!(reordered.parse::<InviteLink>().unwrap(), signed);

        let other_code = link(Some("Acme"), &["coord-1.acme.example"]);
        let other_code = InviteLink {
            code: code(5),
            ..other_code
        }
        .to_string();
        let i = |text: &str| text.split("&i=").nth(1).unwrap()[..64].to_owned();
        let ck = |text: &str| text.split("&ck=").nth(1).unwrap()[..52].to_owned();
        for (from, to) in [
            (
                "c=coord-1.acme.example".to_owned(),
                "c=evil.example".to_owned(),
            ),
            ("&d=acme.example".to_owned(), "&d=acme2.example".to_owned()),
            ("n=Acme".to_owned(), "n=Acne".to_owned()),
            ("&n=Acme".to_owned(), String::new()),
            (i(&text), i(&other_code)),
            (ck(&text), bytes::base32_encode(&[8; 32])),
            ("&s=".to_owned(), "&s=a".to_owned()),
        ] {
            let altered = text.replacen(&from, &to, 1);
            assert_ne!(altered, text, "{from}");
            assert_eq!(
                altered.parse::<InviteLink>(),
                Err(ParseLinkError::Signature),
                "{from}"
            );
            assert_eq!(
                altered.parse::<JoinLink>(),
                Err(ParseLinkError::Signature),
                "{from}"
            );
        }
        // The signature of one kind of link is not the other's.
        let open = OpenLink::new(
            signed.name.clone(),
            signed.domain.clone(),
            signed.org_key,
            signed.coordinators.clone(),
            signed.coordinator_key,
        )
        .unwrap()
        .signed(&key)
        .unwrap();
        let open_text = open.to_string();
        assert_eq!(open_text.parse::<OpenLink>().unwrap(), open);
        assert!(
            matches!(open_text.parse::<JoinLink>(), Ok(JoinLink::Open(link)) if link.is_signed())
        );
        let without_code = text.replacen(&format!("&i={}", i(&text)), "", 1);
        assert_eq!(
            without_code.parse::<OpenLink>(),
            Err(ParseLinkError::Signature)
        );
        assert_eq!(
            open_text
                .replacen("coord-1", "coord-3", 1)
                .parse::<OpenLink>(),
            Err(ParseLinkError::Signature)
        );
        // Only the organization signs its links.
        let stranger = OrgSigningKey::from_secret(&[8; 32]);
        assert_eq!(plain.signed(&stranger), Err(WrongLinkKeyError));
    }

    #[test]
    fn links_fit_the_qr_budget() {
        let one = link(Some("Acme"), &["coord-1.acme.example"]);
        let two = link(
            Some("Acme"),
            &["coord-1.acme.example", "coord-2.acme.example:7448"],
        );
        // The design's example (two coordinators) measured 281 bytes at
        // the root of the web host; `/invite` adds 6.
        let web = two.web_uri(&host());
        assert_eq!(web.len(), 287, "{web}");
        assert_eq!(one.web_uri(&host()).len(), 259);
        assert_eq!(one.to_string().len(), 242);
        assert!(two.fits_qr(&host()));
        let signed = two.signed(&OrgSigningKey::from_secret(&[7; 32])).unwrap();
        assert_eq!(signed.web_uri(&host()).len(), 393);
        assert!(signed.fits_qr(&host()));
        let long = link(
            Some(&"x".repeat(OrgName::MAX_LEN)),
            &[
                &format!("{}.acme.example:7448", "a".repeat(60)),
                &format!("{}.acme.example:7448", "b".repeat(60)),
            ],
        );
        assert!(!long.fits_qr(&host()));
    }

    #[test]
    fn malformed_links_are_refused_with_their_reason() {
        let good = link(None, &["coord.acme.example"]).to_string();
        let i = good.rsplit_once("&i=").unwrap().1;
        let ok = good
            .split("&ok=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();
        let tail = &i[60..];
        let other_tail = if tail == "aaaa" { "bbbb" } else { "aaaa" };
        let cases: Vec<(String, ParseLinkError)> = vec![
            ("aq-abcd".into(), ParseLinkError::Scheme),
            (good.replacen("acequia", "ftp", 1), ParseLinkError::Scheme),
            (good.replacen("join", "leave", 1), ParseLinkError::Shape),
            (
                good.replacen("v=1", "v=2", 1),
                ParseLinkError::UnsupportedVersion,
            ),
            (good.replacen("v=1&", "", 1), ParseLinkError::Parameters),
            (
                format!("{good}&d=other.example"),
                ParseLinkError::Parameters,
            ),
            (
                good.replacen(&format!("&i={i}"), "", 1),
                ParseLinkError::Parameters,
            ),
            (
                good.replacen(i, &i[..i.len() - 8], 1),
                ParseLinkError::Code(ParseInviteError::Encoding),
            ),
            (
                good.replacen(tail, other_tail, 1),
                ParseLinkError::Code(ParseInviteError::Checksum),
            ),
            (
                good.replacen(ok, &ok[..50], 1),
                ParseLinkError::Key(LinkKey::Organization),
            ),
            (
                format!("{good}&c=c2.acme.example&c=c3.acme.example"),
                ParseLinkError::CoordinatorCount(CoordinatorCountError { count: 3 }),
            ),
            (
                good.replacen("&c=coord.acme.example", "&c=coord.acme.example:0", 1),
                ParseLinkError::Coordinator(ParseEndpointError::Port),
            ),
            (
                good.replacen("&d=acme.example", "&d=acme_example", 1),
                ParseLinkError::Domain(DnsNameError::LabelCharacters {
                    label: "acme_example".into(),
                }),
            ),
            (format!("{good}&n=%ZZ"), ParseLinkError::Parameters),
            (
                format!("https://join.acequia.dev/join#{}", &good[15..]),
                ParseLinkError::Shape,
            ),
            (
                format!("https://join.acequia.dev/invite/x#{}", &good[15..]),
                ParseLinkError::Shape,
            ),
            (
                format!("https://join.acequia.dev/invite/#{}", &good[15..]),
                ParseLinkError::Shape,
            ),
            (
                format!("https://join.acequia.dev/#{}", &good[15..]),
                ParseLinkError::Shape,
            ),
            (
                format!("https://join.acequia.dev#{}", &good[15..]),
                ParseLinkError::Shape,
            ),
            (
                format!("https://join.acequia.dev/invites#{}", &good[15..]),
                ParseLinkError::Shape,
            ),
            ("x".repeat(MAX_LINK_LEN + 1), ParseLinkError::TooLong),
        ];
        for (text, expected) in cases {
            assert_eq!(text.parse::<InviteLink>(), Err(expected), "{text}");
        }
        assert!(ParseLinkError::UnsupportedVersion.is_newer_version());
        assert!(!ParseLinkError::Shape.is_newer_version());
    }

    #[test]
    fn debug_hides_the_secret_but_display_carries_it() {
        let link = link(None, &["coord.acme.example"]);
        let debug = format!("{link:?}");
        let i = link.to_string().rsplit_once("&i=").unwrap().1.to_owned();
        assert!(!debug.contains(&i[26..40]));
        assert!(debug.contains("acme.example"));
        assert_eq!(
            link.to_string().parse::<InviteLink>().unwrap().code(),
            link.code()
        );
    }

    #[test]
    fn endpoints_parse_with_an_optional_port() {
        for (text, shown) in [
            ("vpn.acme.example:7447", "vpn.acme.example:7447"),
            ("vpn.acme.example", "vpn.acme.example:7447"),
            ("192.0.2.1", "192.0.2.1:7447"),
            ("192.0.2.1:1", "192.0.2.1:1"),
            ("[2001:db8::1]", "[2001:db8::1]:7447"),
            ("[2001:db8::1]:65535", "[2001:db8::1]:65535"),
            ("VPN.Acme.Example.:7447", "vpn.acme.example:7447"),
        ] {
            let endpoint: CoordinatorEndpoint = text.parse().unwrap();
            assert_eq!(endpoint.to_string(), shown, "{text}");
        }
        for bad in [
            "vpn:0",
            "vpn:70000",
            "10.0.0.300:1",
            "-a:1",
            ":7447",
            "[zz]",
        ] {
            assert!(bad.parse::<CoordinatorEndpoint>().is_err(), "{bad}");
        }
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
            proptest::option::of("[^\\p{Cc}]{1,20}"),
            domain(),
            any::<[u8; 32]>(),
            proptest::collection::vec(endpoint(), 1..=MAX_COORDINATORS),
            any::<[u8; 32]>(),
        )
            .prop_filter_map(
                "names fit",
                |(id, secret, name, domain, org, coordinators, ck)| {
                    let name = match name {
                        Some(name) => Some(OrgName::try_from(name).ok()?),
                        None => None,
                    };
                    Some(
                        InviteLink::new(
                            InviteCode {
                                id: LocalId::from(id),
                                secret: InviteSecret(secret),
                            },
                            name,
                            domain,
                            OrgSigningKey::from_secret(&org).public_key(),
                            coordinators,
                            CoordinatorKey::from(ck),
                        )
                        .unwrap(),
                    )
                },
            )
    }

    proptest! {
        #[test]
        fn every_link_round_trips(link in any_link(), web in domain()) {
            prop_assert_eq!(link.to_string().parse::<InviteLink>().unwrap(), link.clone());
            let web = HostName::try_from(web.as_str()).unwrap();
            prop_assert_eq!(link.web_uri(&web).parse::<InviteLink>().unwrap(), link.clone());
        }

        #[test]
        fn any_changed_code_character_is_caught(link in any_link(), at in 0usize..64, digit in 0u8..32) {
            let text = link.to_string();
            let start = text.rfind("&i=").unwrap() + 3;
            let mut bytes = text.into_bytes();
            let replacement = b"abcdefghijklmnopqrstuvwxyz234567"[usize::from(digit)];
            prop_assume!(bytes[start + at] != replacement);
            bytes[start + at] = replacement;
            let changed = String::from_utf8(bytes).unwrap();
            prop_assert!(changed.parse::<InviteLink>().is_err());
        }

        #[test]
        fn arbitrary_text_never_panics(text in ".{0,600}") {
            let _ = text.parse::<InviteLink>();
            let _ = format!("acequia://join?{text}").parse::<InviteLink>();
            let _ = format!("https://join.acequia.dev/invite#{text}").parse::<InviteLink>();
        }
    }
}
