//! Golden vectors of the frozen formats this crate defines
//! (docs/compatibility.md): every variant of every enum reachable from the
//! control and replica messages, netmaps as stored and chunked, and the
//! text of links, invite codes, API tokens and coordinator keys.
//!
//! `ACEQUIA_UPDATE_GOLDEN=1 cargo test -p acequia-core --test golden`
//! appends fixtures for new variants; it never rewrites one.

#![expect(
    clippy::unwrap_used,
    reason = "helpers outside #[test] functions panic on failures"
)]

use std::num::NonZeroU16;
use std::path::PathBuf;

use acequia_core::control::{
    ClientMessage, Envelope, Message, NetmapPayload, ProtocolVersion, ReplicaMessage, ServerMessage,
};
use acequia_core::golden::{self, Form};
use acequia_core::{
    ApiToken, CoordinatorEndpoint, CoordinatorKey, EndpointHost, HostName, InviteCode, InviteLink,
    JoinLink, LocalId, Netmap, OpenLink, OrgDomain, OrgName,
};
use serde::de::DeserializeOwned;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name)
}

/// Every variant reachable from `T`, encoded with `encode` and re-encoded
/// after `decode`.
fn check_generated<T: DeserializeOwned>(
    name: &str,
    title: &str,
    home: Option<acequia_core::OrgId>,
    encode: impl Fn(&T) -> Vec<u8>,
    reencode: impl Fn(&[u8]) -> Result<Vec<u8>, String>,
) {
    let generated = golden::generate::<T>(home);
    assert!(
        generated.uncovered.is_empty(),
        "variants without a sample:\n{}",
        generated.uncovered.join("\n")
    );
    let entries: Vec<_> = generated
        .samples
        .iter()
        .map(|sample| (sample.label.clone(), encode(&sample.value)))
        .collect();
    golden::check(&fixture(name), title, Form::Hex, &entries, &reencode)
        .unwrap_or_else(|report| panic!("{report}"));
}

fn check_messages<M: Message + Clone>(name: &str, title: &str) {
    let home = golden::home();
    check_generated::<M>(
        name,
        title,
        Some(home),
        |message| {
            Envelope::new(ProtocolVersion::V1, message.clone())
                .encode(Some(home))
                .expect("generated messages encode")
        },
        |bytes| {
            let envelope = Envelope::<M>::decode(bytes, Some(home)).map_err(|e| e.to_string())?;
            envelope.encode(Some(home)).map_err(|e| e.to_string())
        },
    );
}

#[test]
fn client_messages() {
    check_messages::<ClientMessage>(
        "client_message.hex",
        "Control protocol v1: node to coordinator frames (Envelope, home-relative ids).",
    );
}

#[test]
fn server_messages() {
    check_messages::<ServerMessage>(
        "server_message.hex",
        "Control protocol v1: coordinator to node frames (Envelope, home-relative ids).",
    );
}

#[test]
fn replica_messages() {
    check_messages::<ReplicaMessage>(
        "replica_message.hex",
        "Replica protocol v1: frames between coordinator replicas (Envelope, home-relative ids).",
    );
}

#[test]
fn netmaps_as_stored() {
    let home = golden::home();
    check_generated::<Netmap>(
        "netmap.hex",
        "Netmap::encode with the home organization (stored by the coordinator and nodes).",
        Some(home),
        |netmap| netmap.encode(Some(home)).expect("netmaps encode"),
        |bytes| {
            Netmap::decode(bytes, Some(home))
                .map_err(|e| e.to_string())?
                .encode(Some(home))
                .map_err(|e| e.to_string())
        },
    );
}

#[test]
fn chunked_payloads() {
    let home = golden::home();
    check_generated::<NetmapPayload>(
        "netmap_payload.hex",
        "NetmapPayload::encode: the bytes a chunk transfer carries.",
        Some(home),
        |payload| payload.encode(Some(home)).expect("payloads encode"),
        |bytes| {
            NetmapPayload::decode(bytes, Some(home))
                .map_err(|e| e.to_string())?
                .encode(Some(home))
                .map_err(|e| e.to_string())
        },
    );
}

fn text(name: &str, title: &str, entries: &[(&str, String)], reencode: fn(&str) -> Option<String>) {
    let entries: Vec<_> = entries
        .iter()
        .map(|(label, text)| ((*label).to_owned(), text.clone().into_bytes()))
        .collect();
    let reencode = |bytes: &[u8]| {
        let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
        reencode(text)
            .map(String::into_bytes)
            .ok_or_else(|| "does not parse".to_owned())
    };
    golden::check(&fixture(name), title, Form::Text, &entries, &reencode)
        .unwrap_or_else(|report| panic!("{report}"));
}

fn invite_link(coordinators: Vec<CoordinatorEndpoint>, name: Option<&str>) -> InviteLink {
    InviteLink::new(
        InviteCode::from_parts(LocalId::from([3; 16]), [4; 20]),
        name.map(|name| OrgName::try_from(name.to_owned()).unwrap()),
        OrgDomain::try_from("acme.example".to_owned()).unwrap(),
        golden::signing_key().public_key(),
        coordinators,
        CoordinatorKey::from([5; 32]),
    )
    .unwrap()
}

fn endpoints() -> Vec<CoordinatorEndpoint> {
    vec![
        "head.acme.example".parse().unwrap(),
        CoordinatorEndpoint::new(
            EndpointHost::Ip("2001:db8::1".parse().unwrap()),
            NonZeroU16::new(7448).unwrap(),
        ),
    ]
}

#[test]
fn links() {
    let web = HostName::try_from("join.acme.example".to_owned()).unwrap();
    let two = invite_link(endpoints(), Some("Acmé Inc"));
    let one = invite_link(endpoints().into_iter().take(1).collect(), None);
    let open = OpenLink::new(
        Some(OrgName::try_from("Acme".to_owned()).unwrap()),
        OrgDomain::try_from("acme.example".to_owned()).unwrap(),
        golden::signing_key().public_key(),
        endpoints(),
        CoordinatorKey::from([5; 32]),
    )
    .unwrap();
    text(
        "links.txt",
        "Invite and open links v1 (custom scheme and https spelling).",
        &[
            ("invite", two.to_string()),
            ("invite-web", two.web_uri(&web)),
            ("invite-one-coordinator", one.to_string()),
            ("open", open.to_string()),
            ("open-web", open.web_uri(&web)),
        ],
        |text| match text.parse::<JoinLink>().ok()? {
            JoinLink::Invite(link) if text.starts_with("https://") => {
                Some(link.web_uri(&web_host(text)?))
            }
            JoinLink::Invite(link) => Some(link.to_string()),
            JoinLink::Open(link) if text.starts_with("https://") => {
                Some(link.web_uri(&web_host(text)?))
            }
            JoinLink::Open(link) => Some(link.to_string()),
        },
    );
}

fn web_host(uri: &str) -> Option<HostName> {
    let host = uri.strip_prefix("https://")?.split('/').next()?;
    HostName::try_from(host.to_owned()).ok()
}

#[test]
fn codes_tokens_and_keys() {
    text(
        "texts.txt",
        "Text forms: invite codes, API tokens, coordinator keys.",
        &[
            (
                "invite-code",
                InviteCode::from_parts(LocalId::from([3; 16]), [4; 20]).to_string(),
            ),
            (
                "api-token",
                ApiToken::from_parts(LocalId::from([6; 16]), [7; 20]).to_string(),
            ),
            ("coordinator-key", CoordinatorKey::from([5; 32]).to_string()),
        ],
        |text| {
            if let Ok(code) = text.parse::<InviteCode>() {
                Some(code.to_string())
            } else if let Ok(token) = text.parse::<ApiToken>() {
                Some(token.to_string())
            } else {
                text.parse::<CoordinatorKey>()
                    .ok()
                    .map(|key| key.to_string())
            }
        },
    );
}
