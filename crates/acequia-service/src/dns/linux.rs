//! Linux system DNS: systemd-resolved over D-Bus.
//!
//! Per link, the stub becomes the DNS server (`SetLinkDNS`, or
//! `SetLinkDNSEx` for a port other than 53) and the mesh zones its routing
//! domains (`SetLinkDomains` with `route_only`), plus `.` when the stub is
//! the default route (`SetLinkDefaultRoute`). LLMNR, mDNS, DNSSEC and
//! DNS-over-TLS are turned off on the link: the stub speaks plain DNS and
//! the mesh zones are unsigned. `RevertLink` undoes everything; resolved
//! also forgets the link when the interface disappears.
//!
//! Manual check on a host with resolved, while the service runs:
//! `resolvectl status <tun>` lists the stub and `~<org domain>` plus the
//! reverse zones; `resolvectl query <device>.<org domain>` answers from it.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use zbus::Connection;

use super::{DnsError, DnsRouting};

const RESOLVE1: &str = "org.freedesktop.resolve1";
const RESOLVE1_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVE1_MANAGER: &str = "org.freedesktop.resolve1.Manager";
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// `AF_INET` / `AF_INET6` as resolved's D-Bus API uses them.
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

/// Who manages the system resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// systemd-resolved: `/etc/resolv.conf` points at its stub.
    Resolved,
    /// `NetworkManager` writes `/etc/resolv.conf` itself.
    NetworkManager,
    /// Nobody: a static `/etc/resolv.conf`.
    ResolvConf,
}

/// Detects the backend from `/etc/resolv.conf` and running services.
#[must_use]
pub fn detect() -> Backend {
    let contents = std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    Backend::classify(&contents, Path::new("/run/NetworkManager").exists())
}

impl Backend {
    /// Backend for a resolv.conf with `contents`, given whether
    /// `NetworkManager` runs.
    #[must_use]
    pub fn classify(resolv_conf: &str, network_manager: bool) -> Self {
        let resolved = resolv_conf.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("nameserver")
                && matches!(words.next(), Some("127.0.0.53" | "127.0.0.54"))
        });
        if resolved {
            Self::Resolved
        } else if network_manager {
            Self::NetworkManager
        } else {
            Self::ResolvConf
        }
    }

    /// Error for the backends without an implementation.
    fn unsupported(self) -> Option<DnsError> {
        match self {
            Self::Resolved => None,
            Self::NetworkManager => Some(DnsError::Unsupported {
                backend: "NetworkManager",
                hint: "enable systemd-resolved (NetworkManager `dns=systemd-resolved`) for mesh names",
            }),
            Self::ResolvConf => Some(DnsError::Unsupported {
                backend: "a static /etc/resolv.conf",
                hint: "enable systemd-resolved for mesh names",
            }),
        }
    }
}

/// One `SetLinkDNSEx` server: family, address, port, TLS server name.
pub type DnsServerEx = (i32, Vec<u8>, u16, String);

/// The D-Bus calls that configure one link, as plain values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCalls {
    /// Interface index.
    pub ifindex: i32,
    /// `SetLinkDNS` servers `(family, address bytes)`, when the stub is on
    /// port 53.
    pub dns: Option<Vec<(i32, Vec<u8>)>>,
    /// `SetLinkDNSEx` servers `(family, address, port, server name)`
    /// otherwise.
    pub dns_ex: Option<Vec<DnsServerEx>>,
    /// `SetLinkDomains` entries `(domain, route_only)`.
    pub domains: Vec<(String, bool)>,
    /// `SetLinkDefaultRoute`.
    pub default_route: bool,
}

impl LinkCalls {
    /// Calls for link `ifindex` and `routing`.
    ///
    /// # Errors
    ///
    /// [`DnsError::InterfaceIndex`] when `ifindex` does not fit an `int32`.
    pub fn new(ifindex: u32, routing: &DnsRouting) -> Result<Self, DnsError> {
        let index = i32::try_from(ifindex).map_err(|_| DnsError::InterfaceIndex(ifindex))?;
        let (family, address) = match routing.stub.ip() {
            IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
            IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
        };
        let (dns, dns_ex) = if routing.stub.port() == 53 {
            (Some(vec![(family, address)]), None)
        } else {
            (
                None,
                Some(vec![(family, address, routing.stub.port(), String::new())]),
            )
        };
        let mut domains: Vec<(String, bool)> = routing
            .zones
            .iter()
            .map(|zone| (zone.clone(), true))
            .collect();
        if routing.default_route {
            domains.push((".".to_owned(), true));
        }
        Ok(Self {
            ifindex: index,
            dns,
            dns_ex,
            domains,
            default_route: routing.default_route,
        })
    }
}

/// A link configured in systemd-resolved.
#[derive(Debug)]
pub struct ResolvedLink {
    connection: Connection,
    ifindex: i32,
}

impl ResolvedLink {
    /// Detects the backend and, for systemd-resolved, configures link
    /// `ifindex` with `routing`.
    ///
    /// # Errors
    ///
    /// [`DnsError::Unsupported`] for backends without an implementation,
    /// [`DnsError::Resolved`] when a D-Bus call fails.
    pub async fn configure(ifindex: u32, routing: &DnsRouting) -> Result<Self, DnsError> {
        if let Some(error) = detect().unsupported() {
            return Err(error);
        }
        let calls = LinkCalls::new(ifindex, routing)?;
        let link = Self::connect(ifindex).await?;
        if let Err(error) = link.apply(&calls).await {
            link.revert().await;
            return Err(error);
        }
        tracing::info!(
            ifindex,
            zones = routing.zones.len(),
            default_route = routing.default_route,
            "systemd-resolved routes mesh names to the stub"
        );
        Ok(link)
    }

    /// Connects to resolved for link `ifindex` without changing it.
    ///
    /// # Errors
    ///
    /// [`DnsError`] when the index is out of range or the system bus is
    /// unreachable.
    pub async fn connect(ifindex: u32) -> Result<Self, DnsError> {
        let ifindex = i32::try_from(ifindex).map_err(|_| DnsError::InterfaceIndex(ifindex))?;
        let connection = Connection::system()
            .await
            .map_err(|source| DnsError::Resolved {
                op: "connect to the system bus",
                source,
            })?;
        Ok(Self {
            connection,
            ifindex,
        })
    }

    async fn apply(&self, calls: &LinkCalls) -> Result<(), DnsError> {
        let index = self.ifindex;
        if let Some(dns) = &calls.dns {
            self.call("SetLinkDNS", &(index, dns)).await?;
        }
        if let Some(dns_ex) = &calls.dns_ex {
            self.call("SetLinkDNSEx", &(index, dns_ex)).await?;
        }
        self.call("SetLinkDomains", &(index, &calls.domains))
            .await?;
        self.call("SetLinkDefaultRoute", &(index, calls.default_route))
            .await?;
        self.call("SetLinkLLMNR", &(index, "no")).await?;
        self.call("SetLinkMulticastDNS", &(index, "no")).await?;
        self.call("SetLinkDNSSEC", &(index, "no")).await?;
        self.call("SetLinkDNSOverTLS", &(index, "no")).await?;
        Ok(())
    }

    /// Upstream servers resolved uses on other links and globally, for the
    /// stub to forward names outside the mesh to (port 53).
    ///
    /// # Errors
    ///
    /// [`DnsError::Resolved`] when the property cannot be read.
    pub async fn upstreams(&self) -> Result<Vec<SocketAddr>, DnsError> {
        let reply = self
            .connection
            .call_method(
                Some(RESOLVE1),
                RESOLVE1_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(RESOLVE1_MANAGER, "DNS"),
            )
            .await
            .map_err(|source| DnsError::Resolved {
                op: "read DNS servers",
                source,
            })?;
        let value: zbus::OwnedVariant =
            reply
                .body()
                .deserialize()
                .map_err(|source| DnsError::Resolved {
                    op: "decode DNS servers",
                    source,
                })?;
        let servers: Vec<(i32, i32, Vec<u8>)> =
            value
                .try_into()
                .map_err(|source: zbus::Error| DnsError::Resolved {
                    op: "decode DNS servers",
                    source,
                })?;
        Ok(upstreams_excluding(&servers, self.ifindex))
    }

    /// Hands the link back to resolved's defaults. Failures are logged:
    /// shutdown continues, and resolved drops the link with the interface.
    pub async fn revert(&self) {
        if let Err(error) = self.call("RevertLink", &(self.ifindex,)).await {
            tracing::warn!(%error, "cannot revert the tunnel link in systemd-resolved");
        }
    }

    async fn call<B>(&self, method: &'static str, body: &B) -> Result<(), DnsError>
    where
        B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType + Sync,
    {
        self.connection
            .call_method(
                Some(RESOLVE1),
                RESOLVE1_PATH,
                Some(RESOLVE1_MANAGER),
                method,
                body,
            )
            .await
            .map(drop)
            .map_err(|source| DnsError::Resolved { op: method, source })
    }
}

/// Servers of the `DNS` property `(ifindex, family, address)`, without
/// those of `own` (the stub itself).
fn upstreams_excluding(servers: &[(i32, i32, Vec<u8>)], own: i32) -> Vec<SocketAddr> {
    servers
        .iter()
        .filter(|(ifindex, _, _)| *ifindex != own)
        .filter_map(|(_, family, address)| {
            let ip = match (*family, address.len()) {
                (AF_INET, 4) => IpAddr::from(<[u8; 4]>::try_from(address.as_slice()).ok()?),
                (AF_INET6, 16) => IpAddr::from(<[u8; 16]>::try_from(address.as_slice()).ok()?),
                _ => return None,
            };
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::dns::STUB_ADDR;

    #[test]
    fn classifies_resolv_conf() {
        let resolved =
            "# managed by resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n";
        assert_eq!(Backend::classify(resolved, true), Backend::Resolved);
        assert_eq!(
            Backend::classify("nameserver 192.168.1.1\n", true),
            Backend::NetworkManager
        );
        assert_eq!(
            Backend::classify("nameserver 192.168.1.1\n", false),
            Backend::ResolvConf
        );
        assert_eq!(
            Backend::classify("#nameserver 127.0.0.53\n", false),
            Backend::ResolvConf
        );
        assert!(matches!(
            Backend::NetworkManager.unsupported(),
            Some(DnsError::Unsupported { .. })
        ));
        assert!(Backend::Resolved.unsupported().is_none());
    }

    #[test]
    fn builds_split_dns_calls() {
        let routing = DnsRouting {
            stub: SocketAddr::new(IpAddr::V4(STUB_ADDR), 53),
            zones: vec!["acme.example".to_owned(), "64.100.in-addr.arpa".to_owned()],
            default_route: false,
        };
        let calls = LinkCalls::new(7, &routing).unwrap();
        assert_eq!(calls.ifindex, 7);
        assert_eq!(calls.dns, Some(vec![(AF_INET, vec![100, 100, 100, 100])]));
        assert_eq!(calls.dns_ex, None);
        assert_eq!(
            calls.domains,
            vec![
                ("acme.example".to_owned(), true),
                ("64.100.in-addr.arpa".to_owned(), true)
            ]
        );
        assert!(!calls.default_route);
    }

    #[test]
    fn default_route_and_custom_port() {
        let routing = DnsRouting {
            stub: SocketAddr::new(IpAddr::V4(STUB_ADDR), 5353),
            zones: vec!["acme.example".to_owned()],
            default_route: true,
        };
        let calls = LinkCalls::new(3, &routing).unwrap();
        assert_eq!(calls.dns, None);
        assert_eq!(
            calls.dns_ex,
            Some(vec![(
                AF_INET,
                vec![100, 100, 100, 100],
                5353,
                String::new()
            )])
        );
        assert_eq!(calls.domains.last(), Some(&(".".to_owned(), true)));
        assert!(calls.default_route);
        assert!(matches!(
            LinkCalls::new(u32::MAX, &routing),
            Err(DnsError::InterfaceIndex(_))
        ));
    }

    #[test]
    fn upstreams_skip_the_stub_link() {
        let servers = vec![
            (0, AF_INET, vec![9, 9, 9, 9]),
            (
                2,
                AF_INET6,
                Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets().to_vec(),
            ),
            (7, AF_INET, vec![100, 100, 100, 100]),
            (3, AF_INET, vec![1, 2, 3]),
        ];
        let upstreams = upstreams_excluding(&servers, 7);
        assert_eq!(upstreams.len(), 2);
        assert_eq!(upstreams[0], "9.9.9.9:53".parse::<SocketAddr>().unwrap());
    }

    /// Reads the live `DNS` property; needs a running systemd-resolved.
    #[tokio::test]
    #[ignore = "needs systemd-resolved on the system bus"]
    async fn reads_upstreams_from_resolved() {
        let link = ResolvedLink::connect(u32::MAX >> 1).await.unwrap();
        let upstreams = link.upstreams().await.unwrap();
        assert_ne!(upstreams.len(), 0);
    }

    /// Sends the real calls for a link that does not exist: resolved must
    /// reject the link (or the caller's privileges), never the arguments.
    #[tokio::test]
    #[ignore = "needs systemd-resolved on the system bus"]
    async fn resolved_accepts_the_call_signatures() {
        let routing = DnsRouting {
            stub: DnsRouting::default_stub(),
            zones: vec!["acme.example".to_owned()],
            default_route: false,
        };
        let error = ResolvedLink::configure(999_999, &routing)
            .await
            .unwrap_err();
        let message = format!("{error:?}");
        assert!(!message.contains("InvalidArgs"), "{message}");
        eprintln!("expected refusal: {message}");
    }
}
