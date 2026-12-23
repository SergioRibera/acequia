//! What an event carries and how its payload is written for a webhook.
//!
//! The outbox keeps every event with names ([`EventData`]); a webhook
//! asking for identifiers only gets them stripped when its payload is
//! written ([`EventData::identifiers`]). Nothing here holds an address,
//! an endpoint, a secret or an invite link: the types have no field for
//! them.

use acequia_core::control::admin::{EventType, WebhookContent};
use acequia_core::{Id, IdKind};
use serde::{Deserialize, Serialize};

use crate::store::EventRow;

/// An id as payloads write it: 32 hex digits, as in the HTTP API.
pub(crate) fn id<K: IdKind>(id: Id<K>) -> String {
    id.local().to_string()
}

/// Something with an id and, in full payloads, a name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Named {
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
}

impl Named {
    pub(crate) fn new<K: IdKind>(of: Id<K>, name: impl Into<String>) -> Self {
        Self {
            id: id(of),
            name: Some(name.into()),
        }
    }

    pub(crate) fn bare<K: IdKind>(of: Id<K>) -> Self {
        Self {
            id: id(of),
            name: None,
        }
    }

    fn strip(&mut self) {
        self.name = None;
    }
}

/// Who did it: a person, or an API token acting for one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct By {
    /// `user` or `token`.
    pub(crate) kind: String,
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
}

/// Whom an invitation is for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InviteTarget {
    /// `user`, `placeholder` or `guest`.
    pub(crate) kind: String,
    /// The person, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) user: Option<Named>,
}

/// An invitation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Invite {
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<InviteTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) groups: Vec<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) external_ref: Option<String>,
}

/// A change request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Request {
    pub(crate) id: String,
    pub(crate) author: String,
    pub(crate) role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) summary: Option<String>,
}

/// An exit node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Exit {
    pub(crate) device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) region: Option<String>,
}

/// An event's `data`, per the contract's table: only the fields its type
/// carries are set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EventData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device: Option<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) user: Option<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) invite: Option<Invite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) request: Option<Request>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) exit: Option<Exit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token: Option<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) by: Option<By>,
    /// Why a device was revoked (`admin`, `token`, `scim` or `left`), or
    /// who suspended a person or let them back in (`admin`, `token` or
    /// `scim`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    /// The directory that is failing (`okta`, `entra`, `authentik` or
    /// `generic`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) provider: Option<String>,
    /// How its last call failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_error: Option<String>,
    /// How a request was decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) decision: Option<String>,
    /// The policy version a request applied as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<u64>,
    /// Failing posture checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checks: Option<Vec<String>>,
    /// Devices allowed to use an exit node now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) users_now: Option<u32>,
    /// When a token expires (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<String>,
    /// The directory revision of a directory event, set when the payload
    /// is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revision: Option<u64>,
    /// The analytics alert that fired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) alert: Option<Alert>,
}

/// An analytics alert that crossed its threshold: the dataset's id and
/// metric, the value over the window and the threshold, the group it
/// watches. Never a device, a person or a name below the `k` threshold.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Alert {
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    pub(crate) dataset: String,
    pub(crate) metric: String,
    pub(crate) comparison: String,
    pub(crate) value: i64,
    pub(crate) threshold: i64,
    pub(crate) window_hours: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) group: Option<Named>,
}

impl EventData {
    /// Every id with the name beside it, whether or not it carries one.
    fn each_named(&mut self, mut visit: impl FnMut(&str, &mut Option<String>)) {
        let invite = self.invite.as_mut();
        let named = [&mut self.device, &mut self.user, &mut self.token]
            .into_iter()
            .flatten()
            .chain(invite.into_iter().flat_map(|invite| {
                invite
                    .target
                    .as_mut()
                    .and_then(|target| target.user.as_mut())
                    .into_iter()
                    .chain(&mut invite.groups)
            }))
            .chain(self.alert.as_mut().and_then(|alert| alert.group.as_mut()));
        for named in named {
            visit(&named.id, &mut named.name);
        }
        if let Some(by) = &mut self.by {
            visit(&by.id, &mut by.name);
        }
        if let Some(exit) = &mut self.exit {
            visit(&exit.device, &mut exit.name);
        }
    }

    /// The names the event gives `id`.
    pub(crate) fn names_of(&mut self, id: &str) -> Vec<String> {
        let mut names = Vec::new();
        self.each_named(|named, name| {
            if named == id {
                names.extend(name.clone());
            }
        });
        names
    }

    /// Replaces the names of the ids `new_name` knows.
    pub(crate) fn rename(&mut self, new_name: impl Fn(&str) -> Option<String>) {
        self.each_named(|id, name| {
            if let (Some(name), Some(new)) = (name, new_name(id)) {
                *name = new;
            }
        });
    }

    /// Every text that is not an id, a time or one of a fixed set.
    pub(crate) fn each_text(&mut self, mut visit: impl FnMut(&mut String)) {
        self.each_named(|_, name| {
            if let Some(name) = name {
                visit(name);
            }
        });
        let texts = [
            self.invite
                .as_mut()
                .and_then(|invite| invite.external_ref.as_mut()),
            self.request
                .as_mut()
                .and_then(|request| request.summary.as_mut()),
            self.exit.as_mut().and_then(|exit| exit.region.as_mut()),
            self.alert.as_mut().and_then(|alert| alert.name.as_mut()),
        ];
        texts.into_iter().flatten().for_each(visit);
    }

    /// Ids, enumerated values, counts and times only: no names, emails,
    /// summaries, regions, selectors or external references.
    #[must_use]
    pub(crate) fn identifiers(mut self) -> Self {
        for named in [&mut self.device, &mut self.user, &mut self.token]
            .into_iter()
            .flatten()
        {
            named.strip();
        }
        if let Some(invite) = &mut self.invite {
            invite.selector = None;
            invite.external_ref = None;
            for group in &mut invite.groups {
                group.strip();
            }
            if let Some(user) = invite
                .target
                .as_mut()
                .and_then(|target| target.user.as_mut())
            {
                user.strip();
            }
        }
        if let Some(request) = &mut self.request {
            request.summary = None;
        }
        if let Some(exit) = &mut self.exit {
            exit.name = None;
            exit.region = None;
        }
        if let Some(by) = &mut self.by {
            by.name = None;
        }
        if let Some(alert) = &mut self.alert {
            alert.name = None;
            if let Some(group) = &mut alert.group {
                group.strip();
            }
        }
        self
    }
}

/// The JSON body of `event` for a webhook with `content`, for the
/// organization `org` (its domain).
///
/// # Errors
///
/// When the stored data does not decode.
pub(crate) fn payload(
    event: &EventRow,
    org: &str,
    content: WebhookContent,
) -> Result<Vec<u8>, serde_json::Error> {
    #[derive(Serialize)]
    struct Body<'a> {
        id: &'a str,
        #[serde(rename = "type")]
        kind: &'static str,
        timestamp: String,
        org: &'a str,
        data: EventData,
    }
    let mut data: EventData = serde_json::from_str(&event.data)?;
    data.revision = event.revision;
    if content == WebhookContent::Identifiers {
        data = data.identifiers();
    }
    serde_json::to_vec(&Body {
        id: &event.id,
        kind: event.kind.as_str(),
        timestamp: event.occurred_at.to_string(),
        org,
        data,
    })
}

/// Whether events of `kind` name who caused them.
pub(crate) const fn names_actor(kind: EventType) -> bool {
    matches!(
        kind,
        EventType::DeviceApproved
            | EventType::DeviceRejected
            | EventType::DeviceRevoked
            | EventType::InviteCreated
            | EventType::InviteRevoked
            | EventType::UserCreated
            | EventType::UserLinked
            | EventType::UserSuspended
            | EventType::UserReactivated
    )
}

/// `evt_` and the base32 of 16 random bytes.
///
/// # Errors
///
/// When no randomness is available.
pub(crate) fn event_id() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)?;
    Ok(format!("evt_{}", crate::store::base32(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Timestamp;

    fn full() -> EventData {
        EventData {
            device: Some(Named {
                id: "d1".to_owned(),
                name: Some("ana-laptop".to_owned()),
            }),
            user: Some(Named {
                id: "u1".to_owned(),
                name: Some("ana.gomez".to_owned()),
            }),
            invite: Some(Invite {
                id: "i1".to_owned(),
                selector: Some("aq-abc".to_owned()),
                target: Some(InviteTarget {
                    kind: "placeholder".to_owned(),
                    user: Some(Named {
                        id: "u1".to_owned(),
                        name: Some("ana.gomez".to_owned()),
                    }),
                }),
                groups: vec![Named {
                    id: "g1".to_owned(),
                    name: Some("devs".to_owned()),
                }],
                external_ref: Some("HR-2291".to_owned()),
            }),
            request: Some(Request {
                id: "r1".to_owned(),
                author: "u2".to_owned(),
                role: "network_admin".to_owned(),
                summary: Some("Added ana.gomez to devs.".to_owned()),
            }),
            exit: Some(Exit {
                device: "d2".to_owned(),
                name: Some("exit-madrid".to_owned()),
                region: Some("Madrid".to_owned()),
            }),
            by: Some(By {
                kind: "user".to_owned(),
                id: "u3".to_owned(),
                name: Some("olga".to_owned()),
            }),
            ..EventData::default()
        }
    }

    #[test]
    fn identifiers_keep_ids_and_drop_every_name() {
        let text = serde_json::to_string(&full().identifiers()).unwrap();
        for name in [
            "ana-laptop",
            "ana.gomez",
            "aq-abc",
            "devs",
            "HR-2291",
            "Added",
            "exit-madrid",
            "Madrid",
            "olga",
        ] {
            assert!(!text.contains(name), "{name} in {text}");
        }
        for id in ["d1", "u1", "i1", "g1", "r1", "u2", "d2", "u3"] {
            assert!(text.contains(id), "{id} missing from {text}");
        }
    }

    #[test]
    fn payloads_follow_the_contract_envelope() {
        let event = EventRow {
            id: "evt_x".to_owned(),
            kind: EventType::InviteUsed,
            occurred_at: Timestamp(1_797_240_600),
            revision: Some(7),
            data: serde_json::to_string(&full()).unwrap(),
        };
        let body: serde_json::Value =
            serde_json::from_slice(&payload(&event, "acme.example", WebhookContent::Full).unwrap())
                .unwrap();
        assert_eq!(body["id"], "evt_x");
        assert_eq!(body["type"], "invite.used");
        assert_eq!(body["org"], "acme.example");
        assert_eq!(body["timestamp"], "2026-12-14T09:30:00Z");
        assert_eq!(body["data"]["revision"], 7);
        assert_eq!(body["data"]["device"]["name"], "ana-laptop");
    }

    /// Webhook payload v1 is frozen (docs/compatibility.md): the envelope
    /// and the data of every event type, in both content modes.
    #[test]
    fn payloads_are_frozen() {
        use acequia_core::golden::{self, Form};

        /// What a receiver of payload v1 reads.
        #[derive(Serialize, Deserialize)]
        struct Receiver {
            id: String,
            #[serde(rename = "type")]
            kind: String,
            timestamp: String,
            org: String,
            data: EventData,
        }

        let kinds = golden::generate::<EventType>(None);
        assert!(kinds.uncovered.is_empty(), "{:?}", kinds.uncovered);
        let mut entries = Vec::new();
        for sample in &kinds.samples {
            for (content, mode) in [
                (WebhookContent::Identifiers, "identifiers"),
                (WebhookContent::Full, "full"),
            ] {
                let event = EventRow {
                    id: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                    kind: sample.value,
                    occurred_at: Timestamp(1_797_240_600),
                    revision: Some(7),
                    data: serde_json::to_string(&full()).unwrap(),
                };
                let label = format!("{}/{mode}", sample.value.as_str());
                entries.push((label, payload(&event, "acme.example", content).unwrap()));
            }
        }
        let reencode = |bytes: &[u8]| {
            let read: Receiver = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
            serde_json::to_vec(&read).map_err(|e| e.to_string())
        };
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/webhook_payload.txt");
        golden::check(
            &fixture,
            "Webhook payload v1: one JSON body per event type and content mode.",
            Form::Text,
            &entries,
            &reencode,
        )
        .unwrap_or_else(|report| panic!("{report}"));
    }
}
