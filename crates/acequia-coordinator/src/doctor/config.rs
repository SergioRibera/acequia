//! The configuration by itself: values accepted, and values that do not
//! fit together.

use acequia_core::{IpNetwork, PublicUnicast as _};

use super::{Diagnosis, chain};
use crate::config::{ConfigError, Settings};
use crate::store::Backend;

const AREA: &str = "configuration";

/// Why the configuration was rejected. A parser quotes the text it stopped
/// at, which may be a password: only its first line is told, without what
/// it quotes.
pub(super) fn rejected(error: &ConfigError, out: &mut Diagnosis) {
    out.error(
        AREA,
        without_values(&chain(error)),
        "correct the file or the variable (docs/ops/configuration.md); nothing else was checked",
    );
}

fn without_values(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default();
    // Odd pieces were between double quotes.
    line.split('"')
        .enumerate()
        .map(|(at, piece)| if at % 2 == 1 { "\"…\"" } else { piece })
        .collect()
}

pub(super) fn check(settings: &Settings, out: &mut Diagnosis) {
    let before = out.findings().len();
    links(settings, out);
    web(settings, out);
    metrics(settings, out);
    match Backend::from_url(&settings.database_url) {
        Ok(Backend::Sqlite) if settings.database_url.contains(":memory:") => out.error(
            AREA,
            "database.url is in memory: everything is lost when the coordinator stops",
            "name a file or a Postgres database",
        ),
        Ok(Backend::Sqlite)
            if settings.serve.advertise.is_some() || settings.serve.advertise_public.is_some() =>
        {
            out.warning(
                AREA,
                "this replica advertises itself, and SQLite serves only one",
                "use Postgres to run several replicas (docs/ops/postgres.md), or drop \
                 serve.advertise and serve.advertise_public",
            );
        }
        Ok(_) => {}
        Err(error) => out.error(AREA, error.to_string(), "correct database.url"),
    }
    if cfg!(windows) && !settings.preview {
        out.error(
            AREA,
            "the coordinator is a preview on Windows and does not start",
            "set preview = true to accept that",
        );
    }
    if out.findings().len() == before {
        out.ok(AREA, "accepted, and its values fit together");
    }
}

fn links(settings: &Settings, out: &mut Diagnosis) {
    let links = &settings.invite_links;
    if links.endpoints.is_empty() {
        out.warning(
            AREA,
            "invite.endpoints is empty: invites are codes without a link, and nodes learn no \
             public address",
            "list the public host and UDP port of every coordinator",
        );
    }
    for endpoint in &links.endpoints {
        if endpoint
            .socket_addr()
            .is_some_and(|address| !address.ip().is_public_unicast())
        {
            out.warning(
                AREA,
                format!("invite.endpoints names {endpoint}, which is not a public address"),
                "devices elsewhere cannot join through it: use the address they reach, unless \
                 the network is private on purpose",
            );
        }
    }
    if settings.serve.listen.ip().is_loopback() {
        out.warning(
            AREA,
            format!(
                "serve.listen is {}: only this machine reaches the coordinator",
                settings.serve.listen
            ),
            "listen on `[::]:7447` or the machine's address",
        );
    }
    if links.web_host.is_some() && settings.enrollment.web_listen.is_none() {
        out.warning(
            AREA,
            "invite.web_host is set and nothing serves its page",
            "set web.listen and put it behind the TLS proxy (docs/ops/tls-proxy.md)",
        );
    }
}

fn web(settings: &Settings, out: &mut Diagnosis) {
    let Some(listen) = settings.enrollment.web_listen else {
        return;
    };
    if listen.ip().is_unspecified() || listen.ip().is_public_unicast() {
        out.warning(
            AREA,
            format!("web.listen is {listen}: plain HTTP on every network of the machine"),
            "listen on loopback, or on a private address only the TLS proxy reaches \
             (docs/ops/tls-proxy.md)",
        );
    }
    let proxies = &settings.api.trusted_proxies;
    if proxies.is_empty() {
        let what = "web.trusted_proxies is empty: behind a proxy every client has its address, in \
                    token allowlists, limits and the activity log";
        if settings.api.enabled {
            out.warning(
                AREA,
                what,
                "list the proxy's address (docs/ops/tls-proxy.md)",
            );
        }
    }
    for network in proxies {
        if everyone(network) {
            out.error(
                AREA,
                format!("web.trusted_proxies holds {network}: any client chooses its address"),
                "list the proxy's address only",
            );
        }
    }
    if settings.enrollment.public_url.is_none() {
        out.warning(
            AREA,
            "web.listen is set without a public URL",
            "set web.public_url or invite.web_host to the origin the TLS proxy serves",
        );
    }
}

fn metrics(settings: &Settings, out: &mut Diagnosis) {
    let Some(metrics) = &settings.metrics else {
        return;
    };
    if !metrics.listen.ip().is_loopback() && metrics.allow.iter().any(everyone) {
        out.warning(
            AREA,
            format!("metrics are served to everyone on {}", metrics.listen),
            "list the monitoring hosts in metrics.allow",
        );
    }
}

fn everyone(network: &IpNetwork) -> bool {
    network.to_string().ends_with("/0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_values_and_excerpts_are_left_out() {
        assert_eq!(
            without_values(
                "invalid configuration: invalid type: string \"hunter2\", expected u32\n\
                 1 | password = \"hunter2\""
            ),
            "invalid configuration: invalid type: string \"…\", expected u32"
        );
        assert_eq!(without_values("cut at \"hunt"), "cut at \"…\"");
    }
}
