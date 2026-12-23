//! Ports, the public addresses and the sign-in providers, as seen from this
//! machine.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use acequia_core::PublicUnicast as _;

use super::database::drift;
use super::{Diagnosis, Held, chain};
use crate::config::Settings;
use crate::model::Timestamp;
use crate::oidc::{Oidc, OidcError};

const PORTS: &str = "ports";
const PUBLIC: &str = "public address";
const PROVIDERS: &str = "providers";

/// Longest wait for a request or a lookup.
const PATIENCE: Duration = Duration::from_secs(10);
/// Most of a page that is read.
const PAGE_MAX: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

/// Every configured listener: free, or in use by a running coordinator.
pub(super) async fn ports(settings: &Settings, held: Option<&Held>, out: &mut Diagnosis) {
    let listen = settings.serve.listen;
    let mut listeners = vec![("serve.listen", Transport::Udp, listen)];
    if let Some(port) = settings.serve.relay.filter(|&port| port != 0) {
        listeners.push((
            "the relay",
            Transport::Udp,
            SocketAddr::new(listen.ip(), port),
        ));
    }
    if let Some(web) = settings.enrollment.web_listen {
        listeners.push(("web.listen", Transport::Tcp, web));
    }
    if let Some(metrics) = &settings.metrics {
        listeners.push(("metrics.listen", Transport::Tcp, metrics.listen));
    }
    for (what, transport, address) in listeners {
        let (name, bound) = match transport {
            Transport::Udp => ("UDP", tokio::net::UdpSocket::bind(address).await.map(drop)),
            Transport::Tcp => (
                "TCP",
                tokio::net::TcpListener::bind(address).await.map(drop),
            ),
        };
        let place = format!("{what} ({name} {address})");
        match bound {
            Ok(()) => out.ok(PORTS, format!("{place} is free: no coordinator runs here")),
            Err(error) if error.kind() == ErrorKind::AddrInUse => match held {
                Some(held) if held.replicas > 0 => {
                    out.ok(PORTS, format!("{place} is in use while a coordinator runs"));
                }
                Some(_) => out.warning(
                    PORTS,
                    format!("{place} is in use and no coordinator is known to run"),
                    "see which program holds it (`ss -tulpn`), and stop it or change the \
                         port",
                ),
                None => out.skipped(
                    PORTS,
                    format!("{place} is in use; by what, only the database would tell"),
                ),
            },
            Err(error) => out.error(
                PORTS,
                format!("{place} cannot be opened: {error}"),
                match error.kind() {
                    ErrorKind::PermissionDenied => {
                        "ports below 1024 need the CAP_NET_BIND_SERVICE capability or root: use \
                         another port"
                    }
                    ErrorKind::AddrNotAvailable => {
                        "the machine does not have that address: use one it has, or `[::]`"
                    }
                    _ => "correct the address",
                },
            ),
        }
    }
}

/// The addresses devices and browsers use, and the providers.
pub(super) async fn public(settings: &Settings, now: Timestamp, out: &mut Diagnosis) {
    for endpoint in &settings.invite_links.endpoints {
        resolves(&endpoint.to_string(), out).await;
    }
    if !settings.invite_links.endpoints.is_empty() {
        out.skipped(
            PUBLIC,
            "whether UDP gets in from outside: only a device on another network can tell",
        );
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PATIENCE)
        .build();
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            out.error(
                PUBLIC,
                format!("cannot make requests: {}", chain(&error)),
                "check the system's certificate store",
            );
            return;
        }
    };
    if let (Some(origin), Some(_)) = (
        &settings.enrollment.public_url,
        settings.enrollment.web_listen,
    ) {
        web(&client, origin, out).await;
    }
    providers(&client, settings, now, out).await;
}

async fn resolves(endpoint: &str, out: &mut Diagnosis) {
    let found = tokio::time::timeout(PATIENCE, tokio::net::lookup_host(endpoint)).await;
    let addresses: Vec<SocketAddr> = match found {
        Ok(Ok(addresses)) => addresses.collect(),
        Ok(Err(_)) | Err(_) => Vec::new(),
    };
    if addresses.is_empty() {
        out.error(
            PUBLIC,
            format!("{endpoint} does not resolve"),
            "create its DNS record, or correct invite.endpoints",
        );
    } else if addresses
        .iter()
        .all(|address| !address.ip().is_public_unicast())
    {
        out.warning(
            PUBLIC,
            format!("{endpoint} resolves to private addresses only, from here"),
            "check the record other networks see, unless the network is private on purpose",
        );
    } else {
        out.ok(PUBLIC, format!("{endpoint} resolves"));
    }
}

/// Whether the TLS proxy hands `<origin>/invite` to the coordinator.
async fn web(client: &reqwest::Client, origin: &str, out: &mut Diagnosis) {
    let url = format!("{origin}/invite");
    let proxy = "check the TLS proxy and its certificate (docs/ops/tls-proxy.md), and that the \
                 coordinator runs";
    match client.get(&url).send().await {
        Err(error) => out.error(
            PUBLIC,
            format!("{url} does not answer: {}", chain(&error.without_url())),
            proxy,
        ),
        Ok(response) => {
            let status = response.status();
            let secure = response
                .headers()
                .contains_key(reqwest::header::STRICT_TRANSPORT_SECURITY);
            if status.is_success() && is_invite_page(response).await {
                out.ok(PUBLIC, format!("{url} is the coordinator's page"));
                if !secure && origin.starts_with("https:") {
                    out.warning(
                        PUBLIC,
                        format!("{origin} sends no Strict-Transport-Security"),
                        "add the header at the TLS proxy (docs/ops/tls-proxy.md)",
                    );
                }
            } else {
                out.error(
                    PUBLIC,
                    format!("{url} answers {status}, not with the coordinator's page"),
                    proxy,
                );
            }
        }
    }
}

async fn is_invite_page(mut response: reqwest::Response) -> bool {
    let mut page = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        page.extend_from_slice(&chunk);
        if page.len() > PAGE_MAX {
            return false;
        }
    }
    String::from_utf8_lossy(&page).contains("Open in acequia")
}

async fn providers(
    client: &reqwest::Client,
    settings: &Settings,
    now: Timestamp,
    out: &mut Diagnosis,
) {
    let enrollment = &settings.enrollment;
    if enrollment.providers.is_empty() {
        return;
    }
    let callback = format!(
        "{}/auth/callback",
        enrollment.public_url.as_deref().unwrap_or_default()
    );
    let checked = match Oidc::new(enrollment.providers.clone(), callback) {
        Ok(oidc) => oidc.check().await,
        Err(error) => {
            unusable(&error, out);
            return;
        }
    };
    for (id, issuer, result) in checked {
        match (result, issuer) {
            (Ok(()), Some(issuer)) => {
                out.ok(PROVIDERS, format!("{id}: discovery and signing keys read"));
                if let Some(theirs) = date(client, &issuer).await {
                    drift(now, theirs, &format!("provider {id}"), out);
                }
            }
            (Ok(()), None) => out.skipped(
                PROVIDERS,
                format!("{id}: OAuth 2.0 has no discovery; sign in once to try it"),
            ),
            (Err(error), _) => unusable(&error, out),
        }
    }
}

fn unusable(error: &OidcError, out: &mut Diagnosis) {
    out.error(
        PROVIDERS,
        chain(error),
        "check the issuer in the configuration and that this machine reaches it \
         (docs/ops/providers.md)",
    );
}

/// The clock of `url`'s server, from its `Date` header.
async fn date(client: &reqwest::Client, url: &str) -> Option<Timestamp> {
    let response = client.head(url).send().await.ok()?;
    let date = response.headers().get(reqwest::header::DATE)?;
    http_date(date.to_str().ok()?)
}

/// `Tue, 15 Dec 2026 08:12:31 GMT`.
fn http_date(text: &str) -> Option<Timestamp> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = text.split_once(", ")?.1.split(' ');
    let (day, month, year, time) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let month = MONTHS.iter().position(|&name| name == month)? + 1;
    format!("{year}-{month:02}-{day}T{time}Z").parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates_are_read() {
        let at = http_date("Tue, 15 Dec 2026 08:12:31 GMT").unwrap();
        assert_eq!(at.to_string(), "2026-12-15T08:12:31Z");
        assert_eq!(http_date("yesterday"), None);
    }
}
