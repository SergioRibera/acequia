//! Where a webhook may deliver, checked when its URL is written and again,
//! with fresh name resolution, before every attempt.
//!
//! - `https://` to a host whose every address is public unicast
//!   ([`PublicUnicast`]): loopback, link-local (cloud metadata included),
//!   private, shared `100.64.0.0/10`, unique local, multicast and
//!   unspecified addresses are refused;
//! - `http://` or `https://` to a device of the organization's mesh: a
//!   name `<device>.<org domain>` or an address of its `/48`, delivered
//!   over the mesh (the coordinator's host must be a member).
//!
//! User info and fragments are refused. The connection goes to the
//! addresses checked for the attempt, never to a second resolution, so a
//! name cannot rebind between the check and the connection.

use std::net::{IpAddr, SocketAddr};

use acequia_core::control::admin::WEBHOOK_URL_MAX;
use acequia_core::{OrgDomain, OrgPrefix, PublicUnicast as _};
use url::{Host, Url};

/// Which hosts webhooks may deliver to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WebhookDestinations {
    /// Public `https://` hosts and the organization's mesh.
    #[default]
    Public,
    /// Any address and plain `http://` too: for receivers inside the
    /// operator's own network (`[webhooks] allow_private_destinations`).
    Any,
}

/// A URL that passed the rules, and how its host is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Checked {
    pub(crate) url: Url,
    pub(crate) host: Reach,
}

/// How a webhook's host is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// A device of the mesh, by its name (the first label).
    MeshName(String),
    /// An address of the mesh.
    MeshAddress(IpAddr),
    /// An address outside the mesh.
    Address(IpAddr),
    /// A name outside the mesh, resolved per attempt.
    Name(String),
}

/// Checks `text` against the rules for organization `domain` and
/// `prefix`; why not when it fails.
pub(crate) fn check(
    text: &str,
    domain: &OrgDomain,
    prefix: OrgPrefix,
    destinations: WebhookDestinations,
) -> Result<Checked, &'static str> {
    if text.len() > WEBHOOK_URL_MAX {
        return Err("the URL is longer than 2048 bytes");
    }
    let url = Url::parse(text).map_err(|_| "not an absolute URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the URL must not carry user info");
    }
    if url.fragment().is_some() {
        return Err("the URL must not carry a fragment");
    }
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err("only https:// URLs (http:// inside the mesh)"),
    };
    let host = match url.host() {
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name == domain.as_str() {
                return Err("the organization's domain names no device");
            }
            match name
                .strip_suffix(domain.as_str())
                .and_then(|rest| rest.strip_suffix('.'))
            {
                Some(label) if !label.is_empty() && !label.contains('.') => {
                    Reach::MeshName(label.to_owned())
                }
                Some(_) => return Err("a mesh URL names a device: <device>.<domain>"),
                None => Reach::Name(name),
            }
        }
        Some(Host::Ipv4(ip)) => Reach::Address(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) if prefix.contains(ip) => Reach::MeshAddress(IpAddr::V6(ip)),
        Some(Host::Ipv6(ip)) => Reach::Address(IpAddr::V6(ip)),
        None => return Err("the URL names no host"),
    };
    match (&host, destinations) {
        (Reach::MeshName(_) | Reach::MeshAddress(_), _) | (_, WebhookDestinations::Any) => {}
        (Reach::Address(ip), WebhookDestinations::Public) => {
            if !https {
                return Err("only https:// URLs (http:// inside the mesh)");
            }
            if !ip.is_public_unicast() {
                return Err("the address is not public");
            }
        }
        (Reach::Name(_), WebhookDestinations::Public) => {
            if !https {
                return Err("only https:// URLs (http:// inside the mesh)");
            }
        }
    }
    Ok(Checked { url, host })
}

/// Whether an attempt may connect to `ip` outside the mesh.
pub(crate) fn admitted(ip: IpAddr, destinations: WebhookDestinations) -> bool {
    destinations == WebhookDestinations::Any || ip.is_public_unicast()
}

/// Resolves a name outside the mesh to the addresses an attempt connects
/// to: every address must be admitted.
///
/// # Errors
///
/// [`Unreachable::Dns`] when it does not resolve, [`Unreachable::Refused`]
/// when an address is not admitted.
pub(crate) async fn resolve(
    name: &str,
    port: u16,
    destinations: WebhookDestinations,
) -> Result<Vec<SocketAddr>, Unreachable> {
    let found: Vec<SocketAddr> = tokio::net::lookup_host((name, port))
        .await
        .map_err(|_| Unreachable::Dns)?
        .collect();
    if found.is_empty() {
        return Err(Unreachable::Dns);
    }
    if found.iter().any(|addr| !admitted(addr.ip(), destinations)) {
        return Err(Unreachable::Refused);
    }
    Ok(found)
}

/// Why an attempt has nowhere to connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unreachable {
    /// The name does not resolve, or names no live device of the mesh.
    Dns,
    /// It resolves to an address webhooks may not reach.
    Refused,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> OrgDomain {
        OrgDomain::try_from("acme.example").unwrap()
    }

    fn prefix() -> OrgPrefix {
        let key = acequia_core::OrgSigningKey::from_secret(&[7; 32]);
        OrgPrefix::from(key.public_key().org_id())
    }

    fn check_public(text: &str) -> Result<Reach, &'static str> {
        check(text, &domain(), prefix(), WebhookDestinations::Public).map(|checked| checked.host)
    }

    #[test]
    fn public_https_hosts_and_the_mesh_are_admitted() {
        assert_eq!(
            check_public("https://hooks.example.com/acequia").unwrap(),
            Reach::Name("hooks.example.com".to_owned())
        );
        assert_eq!(
            check_public("https://1.1.1.1/x").unwrap(),
            Reach::Address("1.1.1.1".parse().unwrap())
        );
        assert_eq!(
            check_public("http://alerts.acme.example:8080/x").unwrap(),
            Reach::MeshName("alerts".to_owned())
        );
        let mesh = prefix().network();
        let mut octets = mesh.octets();
        octets[15] = 1;
        let inside = std::net::Ipv6Addr::from(octets);
        assert_eq!(
            check_public(&format!("http://[{inside}]/x")).unwrap(),
            Reach::MeshAddress(IpAddr::V6(inside))
        );
    }

    #[test]
    fn internal_addresses_schemes_and_shapes_are_refused() {
        for refused in [
            "http://hooks.example.com/x",
            "ftp://hooks.example.com/x",
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://10.0.0.5/x",
            "https://192.168.1.1/x",
            "https://172.16.0.1/x",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.1.2/x",
            "https://[fd12:3456::1]/x",
            "https://[fe80::1]/x",
            "https://224.0.0.1/x",
            "https://0.0.0.0/x",
            "https://user:pass@hooks.example.com/x",
            "https://hooks.example.com/x#fragment",
            "https://acme.example/x",
            "https://a.b.acme.example/x",
            "http://xacme.example/x",
            "/relative",
        ] {
            assert!(check_public(refused).is_err(), "{refused} admitted");
        }
        let long = format!("https://hooks.example.com/{}", "a".repeat(WEBHOOK_URL_MAX));
        assert!(check_public(&long).is_err());
        assert!(
            check(
                "http://127.0.0.1:9/x",
                &domain(),
                prefix(),
                WebhookDestinations::Any
            )
            .is_ok()
        );
    }
}
