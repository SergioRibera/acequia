//! Types shared by the acequia coordinator and client: identities, devices,
//! groups and the per-node view of the network the coordinator distributes.
//!
//! Every identifier is scoped to an organization ([`Id`] carries its
//! [`OrgId`]), overlay addresses are derived from identifiers
//! ([`OrgPrefix`]), and device records are signed by the organization key
//! ([`SignedDeviceRecord`]). [`control`] holds the messages nodes and the
//! coordinator exchange.

mod addr;
mod alias;
mod bytes;
pub mod control;
mod device;
mod dns;
mod filter;
pub mod format;
#[cfg(feature = "golden")]
#[doc(hidden)]
pub mod golden;
mod id;
mod invite;
mod netmap;
mod org;
mod posture;
mod public;
pub mod schedule;
mod scim_token;
pub mod shape;
mod static_key;
mod token;
mod wire;

pub use addr::OrgPrefix;
pub use alias::{AliasChanges, AliasError, AliasTable, DEFAULT_ALIAS_HOLD};
pub use device::{
    DeviceName, DevicePublicKey, DeviceRecord, SignedDeviceRecord, TrustedOrgs, VerifyError,
};
pub use dns::{BlocklistFormat, BlocklistRef, NodeDns};
pub use filter::{EmptyPortRange, InboundRule, PortRange, Protocol, Subject, Transport};
pub use id::{
    Alert, AlertId, Ask, AskId, ChangeRequest, ChangeRequestId, Device, DeviceId, DnsList,
    DnsListId, DnsProfile, DnsProfileId, DnsRule, DnsRuleId, Group, GroupId, Id, IdKind, Invite,
    InviteId, LocalId, ParseIdError, Rule, RuleId, Share, ShareId, Token, TokenId, User, UserId,
    Webhook, WebhookId,
};
pub use invite::{
    CoordinatorCountError, CoordinatorEndpoint, DEFAULT_COORDINATOR_PORT, EndpointHost, HostName,
    InviteCode, InviteLink, InviteSecret, InviteVerifier, JoinLink, LINK_SCHEME, LinkKey,
    MAX_COORDINATORS, MAX_LINK_LEN, MAX_QR_LEN, OpenLink, OrgName, OrgNameError,
    ParseEndpointError, ParseInviteError, ParseLinkError, WrongLinkKeyError,
};
pub use netmap::{
    ApplyError, DirectoryNames, Netmap, NetmapDelta, NetmapVersion, NodeAccess, OutboundMode, Peer,
    PeerChanges,
};
pub use org::{DnsNameError, OrgDomain, OrgId, OrgPublicKey, OrgSignature, OrgSigningKey};
pub use posture::{
    CheckKind, ClientVersion, MAX_POSTURE_VALUES, ParsePostureError, PostureCheck, PostureReport,
    PostureRequired, PostureSource, PostureValue,
};
pub use public::PublicUnicast;
pub use scim_token::{ParseScimTokenError, SCIM_TOKEN_PREFIX, ScimToken};
pub use static_key::{CoordinatorKey, ParseKeyError, StaticKeypair};
pub use token::{
    API_TOKEN_DIGITS, API_TOKEN_PREFIX, ApiToken, IpNetwork, ParseNetworkError, ParseTokenError,
    TokenSecret, TokenVerifier,
};
