//! Inbound packet filter rules. The coordinator compiles policy into rules
//! over `(org, …)` subjects; each node enforces the rules of its own netmap
//! against the identity of the peer a packet came from.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{DeviceId, GroupId, OrgId, UserId};

/// Who a rule admits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Subject {
    /// Every device of an organization.
    Org(OrgId),
    /// Devices of members of a group, and devices in the group.
    Group(GroupId),
    /// Devices owned by a user.
    User(UserId),
    /// One device.
    Device(DeviceId),
}

/// Transport protocol a rule admits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Protocol {
    /// Any protocol; ports are ignored.
    Any,
    /// TCP to the rule's ports.
    Tcp,
    /// UDP to the rule's ports.
    Udp,
    /// ICMP / `ICMPv6`; ports are ignored.
    Icmp,
}

/// Inclusive destination port range.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "(u16, u16)", into = "(u16, u16)")]
pub struct PortRange {
    first: u16,
    last: u16,
}

impl PortRange {
    /// Every port.
    pub const ALL: Self = Self {
        first: 0,
        last: u16::MAX,
    };

    /// A single port.
    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    /// Whether `port` lies in the range.
    #[must_use]
    pub const fn contains(&self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

impl Default for PortRange {
    fn default() -> Self {
        Self::ALL
    }
}

/// A range whose first port is above its last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("port range {first}-{last} is empty")]
pub struct EmptyPortRange {
    /// First port given.
    pub first: u16,
    /// Last port given.
    pub last: u16,
}

impl TryFrom<(u16, u16)> for PortRange {
    type Error = EmptyPortRange;

    fn try_from((first, last): (u16, u16)) -> Result<Self, Self::Error> {
        if first > last {
            return Err(EmptyPortRange { first, last });
        }
        Ok(Self { first, last })
    }
}

impl From<PortRange> for (u16, u16) {
    fn from(range: PortRange) -> Self {
        (range.first, range.last)
    }
}

/// Transport of an inbound packet, as the filter sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    /// TCP to a destination port.
    Tcp(u16),
    /// UDP to a destination port.
    Udp(u16),
    /// ICMP or `ICMPv6`.
    Icmp,
    /// Any other IP protocol.
    Other(u8),
}

/// One inbound allow rule. Traffic no rule admits is dropped.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct InboundRule {
    /// Who may connect.
    pub from: Subject,
    /// Over which protocol.
    pub protocol: Protocol,
    /// To which destination ports (TCP / UDP only).
    pub ports: PortRange,
}

/// The identity of a packet's source, from the netmap.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Source<'a> {
    pub(crate) device: DeviceId,
    pub(crate) owner: Option<UserId>,
    pub(crate) groups: &'a BTreeSet<GroupId>,
}

impl InboundRule {
    pub(crate) fn admits(&self, source: Source<'_>, transport: Transport) -> bool {
        self.subject_matches(source) && self.transport_matches(transport)
    }

    fn subject_matches(&self, source: Source<'_>) -> bool {
        match self.from {
            Subject::Org(org) => source.device.org() == org,
            Subject::Group(group) => source.groups.contains(&group),
            Subject::User(user) => source.owner == Some(user),
            Subject::Device(device) => source.device == device,
        }
    }

    fn transport_matches(&self, transport: Transport) -> bool {
        match (self.protocol, transport) {
            (Protocol::Any, _) | (Protocol::Icmp, Transport::Icmp) => true,
            (Protocol::Tcp, Transport::Tcp(port)) | (Protocol::Udp, Transport::Udp(port)) => {
                self.ports.contains(port)
            }
            (Protocol::Tcp | Protocol::Udp | Protocol::Icmp, _) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalId;

    #[test]
    fn port_range_rejects_empty() {
        assert!(PortRange::try_from((10, 9)).is_err());
        let range = PortRange::try_from((10, 20)).unwrap();
        assert!(range.contains(10) && range.contains(20) && !range.contains(21));
    }

    #[test]
    fn rule_matches_subject_and_transport() {
        let org = OrgId::from([1; 32]);
        let group = GroupId::new(org, LocalId::from([2; 16]));
        let groups = BTreeSet::from([group]);
        let source = Source {
            device: DeviceId::new(org, LocalId::from([3; 16])),
            owner: None,
            groups: &groups,
        };
        let ssh = InboundRule {
            from: Subject::Group(group),
            protocol: Protocol::Tcp,
            ports: PortRange::single(22),
        };
        assert!(ssh.admits(source, Transport::Tcp(22)));
        assert!(!ssh.admits(source, Transport::Tcp(23)));
        assert!(!ssh.admits(source, Transport::Udp(22)));

        let other_org = InboundRule {
            from: Subject::Org(OrgId::from([9; 32])),
            ..ssh
        };
        assert!(!other_org.admits(source, Transport::Tcp(22)));
    }
}
