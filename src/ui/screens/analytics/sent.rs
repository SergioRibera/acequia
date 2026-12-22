//! One hour of what this device sends the organization (Q22), every
//! section and every value in it: what a member reads here is the report
//! itself, so ids stay ids and only zeros are left out.

use acequia_core::control::analytics::{
    COMPONENT_APP, COMPONENT_SERVICE, COMPONENT_TUNNEL, ConnectivityHour, DnsDomainsHour, DnsHour,
    ExitServingHour, ExitUseHour, FORM_PHONE, FORM_SERVER, GroupPairsHour, InventoryFacts,
    OFFLINE_BUCKETS, OS_ANDROID, OS_IOS, OS_LINUX, OS_MACOS, OS_WINDOWS, PRODUCT_MOBILE,
    PRODUCT_NODE, PROTOCOL_ICMP, PROTOCOL_TCP, PROTOCOL_UDP, PolicyHour, RTT_BUCKETS,
    SCOPE_EXIT_SERVE, SCOPE_EXIT_USE, Section, ServedPortsHour, StabilityHour, TrafficHour,
};
use acequia_core::{Id, IdKind};
use acequia_i18n::t;
use freya::prelude::*;

use crate::backend::{HourReport, date_hour};
use crate::ui::kit::{data_table, line};
use crate::ui::theme::Palette;

/// Rows of one table; values that are zero are left out.
#[derive(Default)]
struct Values(Vec<Vec<String>>);

impl Values {
    fn count(&mut self, label: impl Into<String>, value: impl Into<u64>) {
        let value = value.into();
        if value > 0 {
            self.text(label, value.to_string());
        }
    }

    fn seconds(&mut self, label: impl Into<String>, secs: u32) {
        if secs > 0 {
            self.text(label, t!("sent-seconds", secs = secs));
        }
    }

    fn bytes(&mut self, label: impl Into<String>, bytes: u64) {
        if bytes > 0 {
            self.text(label, size(bytes));
        }
    }

    fn text(&mut self, label: impl Into<String>, value: impl Into<String>) {
        self.0.push(vec![label.into(), value.into()]);
    }
}

/// Bytes in the largest unit that keeps them above one.
fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{} kB", bytes / 1_000),
        1_000_000..1_000_000_000 => format!("{} MB", bytes / 1_000_000),
        _ => format!("{} GB", bytes / 1_000_000_000),
    }
}

/// The first digits of an id: enough to tell two apart.
fn short<K: IdKind>(id: Id<K>) -> String {
    id.local().to_string().chars().take(8).collect()
}

const fn protocol(code: u8) -> &'static str {
    match code {
        PROTOCOL_TCP => "TCP",
        PROTOCOL_UDP => "UDP",
        PROTOCOL_ICMP => "ICMP",
        _ => "IP",
    }
}

fn dns(hour: &DnsHour) -> Values {
    let mut out = Values::default();
    out.count(t!("analytics-col-queries"), hour.queries);
    out.count(t!("analytics-col-blocked"), hour.blocked);
    out.count(t!("analytics-col-forwarded"), hour.forwarded);
    out.count(t!("sent-dns-mesh"), hour.mesh);
    out.count(t!("sent-dns-cache"), hour.cache_hits);
    out.count(t!("sent-dns-doh"), hour.doh_blocked);
    out.count(t!("sent-dns-canary"), hour.canary);
    out.count(t!("sent-dns-failures"), hour.upstream_failures);
    out.count(t!("sent-dns-limited"), hour.rate_limited);
    out.count(t!("sent-dns-exit"), hour.exit_forwarded);
    for (n, list) in hour.lists.iter().enumerate() {
        out.count(t!("analytics-list-n", n = n + 1), list.blocked);
    }
    for entry in &hour.overrides {
        out.count(
            t!("sent-dns-override", domain = entry.domain.as_str()),
            entry.hits,
        );
    }
    out
}

fn dns_domains(hour: &DnsDomainsHour) -> Values {
    let mut out = Values::default();
    for domain in &hour.domains {
        out.count(domain.name.clone(), domain.hits);
    }
    out
}

/// A histogram's samples per bucket, named by its upper bound.
fn buckets(
    out: &mut Values,
    samples: &[u32],
    last: usize,
    under: impl Fn(u64) -> String,
    over: impl Fn(u64) -> String,
) {
    for (at, count) in samples.iter().enumerate() {
        let label = if at + 1 < last {
            under(1 << at)
        } else {
            over(1 << at.saturating_sub(1))
        };
        out.count(label, *count);
    }
}

/// Tenths of a millisecond as milliseconds.
fn millis(tenths: u64) -> String {
    if tenths < 10 {
        format!("0.{tenths}")
    } else {
        (tenths / 10).to_string()
    }
}

fn connectivity(hour: &ConnectivityHour) -> Values {
    let mut out = Values::default();
    out.seconds(t!("sent-up"), hour.up_secs);
    out.seconds(t!("sent-session"), hour.session_secs);
    out.count(t!("analytics-net-reconnects"), hour.reconnects);
    out.count(t!("analytics-net-replica-change"), hour.replica_changes);
    out.count(t!("sent-minutes-direct"), hour.peer_minutes_direct);
    out.count(t!("sent-minutes-relayed"), hour.peer_minutes_relayed);
    out.count(t!("sent-dials-direct"), hour.dials_direct);
    out.count(t!("sent-dials-relayed"), hour.dials_relayed);
    out.count(t!("sent-dials-failed"), hour.dials_failed);
    buckets(
        &mut out,
        &hour.rtt,
        RTT_BUCKETS,
        |tenths| t!("sent-rtt-under", ms = millis(tenths)),
        |tenths| t!("sent-rtt-over", ms = millis(tenths)),
    );
    buckets(
        &mut out,
        &hour.offline,
        OFFLINE_BUCKETS,
        |secs| t!("sent-offline-under", secs = secs),
        |secs| t!("sent-offline-over", secs = secs),
    );
    out.seconds(t!("sent-locked"), hour.locked_secs);
    out.seconds(t!("sent-locked-down"), hour.locked_down_secs);
    out.count(t!("sent-switched-in"), hour.switched_in);
    out.count(t!("sent-switched-out"), hour.switched_out);
    out
}

fn traffic(hour: &TrafficHour) -> Values {
    let mut out = Values::default();
    for volume in &hour.volumes {
        let scope = match volume.scope {
            SCOPE_EXIT_USE => t!("sent-scope-exit-use"),
            SCOPE_EXIT_SERVE => t!("sent-scope-exit-serve"),
            _ => t!("sent-scope-mesh"),
        };
        let label = if volume.inbound {
            t!(
                "sent-volume-in",
                scope = scope,
                protocol = protocol(volume.protocol)
            )
        } else {
            t!(
                "sent-volume-out",
                scope = scope,
                protocol = protocol(volume.protocol)
            )
        };
        if volume.packets > 0 {
            out.text(
                label,
                t!(
                    "sent-volume",
                    size = size(volume.bytes),
                    packets = volume.packets
                ),
            );
        }
    }
    out.count(t!("analytics-net-admitted-rule"), hour.admitted_rule);
    out.count(t!("analytics-net-admitted-reply"), hour.admitted_reply);
    out.count(t!("analytics-net-admitted-exit"), hour.admitted_exit);
    out.count(t!("analytics-net-no-rule"), hour.dropped_no_rule);
    out.count(t!("analytics-net-dropped-rejected"), hour.dropped_rejected);
    out.count(
        t!("analytics-net-dropped-malformed"),
        hour.dropped_malformed,
    );
    out.count(
        t!("analytics-net-dropped-unroutable"),
        hour.dropped_unroutable,
    );
    out.count(
        t!("analytics-net-dropped-exit-refused"),
        hour.dropped_exit_refused,
    );
    out.count(t!("analytics-net-dropped-gate"), hour.dropped_gate);
    out.bytes(t!("sent-gate-peak"), hour.gate_peak_bytes);
    out
}

fn served_ports(hour: &ServedPortsHour) -> Values {
    let mut out = Values::default();
    for served in &hour.ports {
        let name = protocol(served.protocol);
        let label = if served.port == 0 {
            t!("analytics-net-other-ports", protocol = name)
        } else {
            format!("{name} {}", served.port)
        };
        out.count(label, served.flows);
    }
    out
}

fn group_pairs(hour: &GroupPairsHour) -> Values {
    let mut out = Values::default();
    for pair in &hour.groups {
        out.text(
            t!("sent-group", id = short(pair.group)),
            t!(
                "sent-group-traffic",
                size = size(pair.bytes),
                flows = pair.flows
            ),
        );
    }
    out
}

fn policy(hour: &PolicyHour) -> Values {
    let mut out = Values::default();
    for hit in &hour.hits {
        out.count(t!("sent-rule", id = short(hit.rule)), hit.flows);
    }
    out.count(t!("sent-rule-untagged"), hour.untagged);
    for sender in &hour.dropped {
        out.count(
            t!(
                "sent-refused-device",
                id = short(sender.device),
                protocol = protocol(sender.protocol),
                port = sender.port.to_string()
            ),
            sender.packets,
        );
    }
    out
}

fn exit_serving(hour: &ExitServingHour) -> Values {
    let mut out = Values::default();
    out.seconds(t!("sent-exit-serving"), hour.serving_secs);
    out.count(t!("analytics-fleet-users-peak"), hour.users_peak);
    out.bytes(t!("sent-exit-served-out"), hour.bytes_out);
    out.bytes(t!("sent-exit-served-in"), hour.bytes_in);
    out.count(t!("sent-packets"), hour.packets);
    out.count(t!("analytics-fleet-refused"), hour.refused);
    out
}

fn exit_use(hour: &ExitUseHour) -> Values {
    let mut out = Values::default();
    for used in &hour.exits {
        let id = short(used.exit);
        out.seconds(t!("sent-exit-used", id = id.as_str()), used.secs);
        out.bytes(t!("sent-exit-used-out", id = id.as_str()), used.bytes_out);
        out.bytes(t!("sent-exit-used-in", id = id.as_str()), used.bytes_in);
    }
    out.seconds(t!("analytics-fleet-held"), hour.held_secs);
    out.count(t!("analytics-fleet-fallbacks"), hour.fallbacks);
    out
}

fn inventory(facts: &InventoryFacts) -> Values {
    let mut out = Values::default();
    let os = match facts.os {
        OS_LINUX => "Linux",
        OS_MACOS => "macOS",
        OS_WINDOWS => "Windows",
        OS_ANDROID => "Android",
        OS_IOS => "iOS",
        _ => t!("analytics-other"),
    };
    let os = if facts.os_major > 0 {
        format!("{os} {}", facts.os_major)
    } else {
        os.to_owned()
    };
    out.text(t!("sent-os"), os);
    out.text(
        t!("sent-form"),
        match facts.form {
            FORM_PHONE => t!("analytics-fleet-form-phone"),
            FORM_SERVER => t!("analytics-fleet-form-server"),
            _ => t!("analytics-fleet-form-desktop"),
        },
    );
    out.text(t!("sent-arch"), facts.arch.clone());
    out.text(
        t!("analytics-fleet-check-version"),
        facts.client_version.clone(),
    );
    out.text(
        t!("sent-product"),
        match facts.product {
            PRODUCT_NODE => "acequia-node",
            PRODUCT_MOBILE => t!("sent-product-mobile"),
            _ => "acequia",
        },
    );
    out
}

fn stability(hour: &StabilityHour) -> Values {
    let mut out = Values::default();
    out.text(
        t!("analytics-fleet-check-version"),
        hour.client_version.clone(),
    );
    out.count(t!("sent-starts"), hour.starts);
    for entry in &hour.crashes {
        let component = match entry.component {
            COMPONENT_SERVICE => t!("analytics-fleet-component-service"),
            COMPONENT_TUNNEL => t!("analytics-fleet-component-tunnel"),
            COMPONENT_APP => t!("analytics-fleet-component-app"),
            _ => t!("analytics-other"),
        };
        out.count(t!("sent-crashes", component = component), entry.crashes);
    }
    out
}

/// The title and values of a section, in the names the privacy screen
/// gives its domain.
fn shown(section: &Section) -> (&'static str, Values) {
    match section {
        Section::Dns(hour) => (t!("collected-title-dns"), dns(hour)),
        Section::DnsDomains(hour) => (t!("analytics-blocked-domains"), dns_domains(hour)),
        Section::Connectivity(hour) => (t!("collected-title-connectivity"), connectivity(hour)),
        Section::Traffic(hour) => (t!("collected-title-traffic"), traffic(hour)),
        Section::ServedPorts(hour) => (t!("analytics-net-served-ports"), served_ports(hour)),
        Section::GroupPairs(hour) => (t!("analytics-net-group-pairs"), group_pairs(hour)),
        Section::Policy(hour) => (t!("collected-title-policy"), policy(hour)),
        Section::ExitServing(hour) => (t!("sent-title-exit-serving"), exit_serving(hour)),
        Section::ExitUse(hour) => (t!("collected-title-exit"), exit_use(hour)),
        Section::Inventory(facts) => (t!("collected-title-inventory"), inventory(facts)),
        Section::Stability(hour) => (t!("sent-title-stability"), stability(hour)),
    }
}

/// One hour of a report: a table per section that holds anything.
pub(super) fn hour_table(hour: &HourReport, p: Palette) -> Element {
    let mut out = vec![
        line(
            t!("analytics-hour", when = date_hour(hour.hour.start_secs())),
            13.,
            600,
            p.ink,
        )
        .into_element(),
    ];
    for section in &hour.sections {
        let (title, values) = shown(section);
        if values.0.is_empty() {
            continue;
        }
        out.push(data_table(
            p,
            &[title.to_owned(), t!("sent-col-value").to_owned()],
            &values.0,
        ));
    }
    if out.len() == 1 {
        out.push(crate::ui::kit::hint(t!("sent-nothing-yet"), p).into_element());
    }
    rect()
        .width(Size::fill())
        .spacing(6.)
        .children(out)
        .into_element()
}
