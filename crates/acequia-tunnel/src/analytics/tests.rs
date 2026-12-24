use std::time::UNIX_EPOCH;

use acequia_core::control::analytics::{DOMAIN_DNS, DomainLevel};
use acequia_dns::BlockSource;

use super::*;

const START: u32 = 500_000;

fn at(hour: u32, minute: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::from(hour) * 3_600 + minute * 60)
}

fn policy(version: u32, level: DnsLevel, from_hour: u32) -> AnalyticsPolicy {
    AnalyticsPolicy {
        version,
        domains: vec![DomainLevel {
            code: DOMAIN_DNS,
            level: level.code(),
            from: HourStamp(from_hour).start_secs(),
        }],
        per_device: false,
        retention_days: 90,
        purpose: "Ver qué bloquea el filtro".into(),
        readers: 0b1011,
    }
}

fn collector(limits: AnalyticsLimits) -> Arc<Analytics> {
    Arc::new(Analytics::with_limits(AnalyticsLimits {
        send_delay_max: Duration::ZERO,
        ..limits
    }))
}

fn block(analytics: &Analytics, name: &str, pin: Option<[u8; 32]>, when: SystemTime) {
    // As the filter tells it: only its own endpoints come without a list.
    let source = if pin.is_some() {
        BlockSource::List("https://lists.example".into())
    } else {
        BlockSource::Local
    };
    analytics.blocked(&BlockEvent {
        name,
        source: &source,
        pin: pin.as_ref(),
        tell: false,
        at: when,
    });
}

fn stats(queries: u64, blocked: u64) -> Stats {
    Stats {
        queries,
        blocked,
        ..Stats::default()
    }
}

#[test]
fn hours_close_with_counters_per_list() {
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.set_policy(policy(1, DnsLevel::Counts, 0), at(START, 0));
    analytics.tick(&stats(0, 0), at(START, 0));
    block(&analytics, "ads.example", Some([1; 32]), at(START, 5));
    block(&analytics, "ads.example", Some([1; 32]), at(START, 6));
    block(&analytics, "dns.google", None, at(START, 7));
    analytics.tick(&stats(10, 3), at(START, 30));
    assert!(
        analytics.next_report(Instant::now()).is_none(),
        "the hour is open"
    );
    analytics.tick(&stats(12, 3), at(START + 1, 0));
    let report = analytics.next_report(Instant::now()).unwrap();
    assert_eq!(report.hours.len(), 1);
    let hour = &report.hours[0];
    assert_eq!(hour.hour, HourStamp(START));
    let dns = hour.dns().unwrap();
    // Counted up to the tick that closed the hour.
    assert_eq!((dns.queries, dns.blocked, dns.doh_blocked), (12, 3, 1));
    assert_eq!(
        dns.lists,
        vec![ListCount {
            pin: [1; 32],
            blocked: 2
        }]
    );
    assert!(
        hour.dns_domains().is_none(),
        "names only at the content level"
    );
    analytics.acked(HourStamp(START));
    assert!(analytics.next_report(Instant::now()).is_none());
}

#[test]
fn nothing_is_collected_before_a_policy() {
    let analytics = collector(AnalyticsLimits::desktop());
    block(&analytics, "ads.example", Some([1; 32]), at(START, 5));
    analytics.tick(&stats(5, 1), at(START + 1, 0));
    assert!(analytics.next_report(Instant::now()).is_none());
    assert_eq!(analytics.preview(), AnalyticsPreview::default());
}

#[test]
fn offline_buffers_keep_their_bounds_and_count_what_they_lost() {
    for (limits, kept) in [
        (AnalyticsLimits::desktop(), 168usize),
        (AnalyticsLimits::phone(), 72),
    ] {
        let analytics = collector(limits);
        analytics.set_policy(policy(1, DnsLevel::Counts, 0), at(START, 0));
        // Ten days without the coordinator.
        for hour in START..START + 240 {
            block(&analytics, "ads.example", Some([1; 32]), at(hour, 1));
            analytics.tick(&stats(u64::from(hour - START), 0), at(hour, 59));
        }
        analytics.tick(&stats(240, 0), at(START + 240, 0));
        let preview = analytics.preview();
        assert_eq!(preview.buffered.len(), kept);
        assert_eq!(usize::from(preview.dropped_hours), 240 - kept);
        assert_eq!(
            preview.buffered.first().unwrap().hour,
            HourStamp(START + 240 - u32::try_from(kept).unwrap())
        );
        let report = analytics.next_report(Instant::now()).unwrap();
        assert_eq!(report.hours.len(), REPORT_HOURS_MAX);
        assert_eq!(usize::from(report.hours[0].dropped_hours), 240 - kept);
        analytics.acked(report.through().unwrap());
        let next = analytics.next_report(Instant::now()).unwrap();
        assert_eq!(next.hours[0].dropped_hours, 0, "reported once");
    }
}

#[test]
fn a_clock_jump_never_reopens_a_closed_hour() {
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.set_policy(policy(1, DnsLevel::Counts, 0), at(START, 0));
    analytics.tick(&stats(0, 0), at(START + 3, 0));
    analytics.tick(&stats(1, 0), at(START + 4, 0));
    // The clock goes back two hours: counts land in the open hour.
    block(&analytics, "ads.example", Some([1; 32]), at(START + 2, 30));
    analytics.tick(&stats(2, 1), at(START + 2, 31));
    analytics.tick(&stats(2, 1), at(START + 5, 0));
    let report = analytics.next_report(Instant::now()).unwrap();
    let hours: Vec<_> = report.hours.iter().map(|hour| hour.hour.0).collect();
    assert_eq!(hours, vec![START + 3, START + 4]);
    assert_eq!(report.hours[1].dns().unwrap().lists[0].blocked, 1);
}

#[test]
fn content_waits_for_its_time_and_lowering_drops_it_at_once() {
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.set_policy(policy(1, DnsLevel::Counts, 0), at(START, 0));
    analytics.tick(&stats(0, 0), at(START, 0));
    // Raised now, effective 24 hours later.
    let change = analytics
        .set_policy(
            policy(2, DnsLevel::CountsAndDomains, START + 24),
            at(START, 10),
        )
        .unwrap();
    assert!(change.rose);
    block(&analytics, "ads.example", Some([1; 32]), at(START, 20));
    analytics.tick(&stats(1, 1), at(START + 1, 0));
    let first = analytics.preview().buffered[0].clone();
    assert!(first.dns_domains().is_none(), "before the delay");
    assert_eq!(first.policy_version, 1);
    for hour in START + 1..START + 25 {
        block(&analytics, "ads.example", Some([1; 32]), at(hour, 20));
        analytics.tick(&stats(1, 1), at(hour + 1, 0));
    }
    let preview = analytics.preview();
    let last = preview.buffered.last().unwrap();
    assert_eq!(last.hour, HourStamp(START + 24));
    assert_eq!(last.dns_domains().unwrap().domains[0].name, "ads.example");
    assert_eq!(last.policy_version, 2);
    // Lowered: the names leave the buffer and the open hour at once.
    block(&analytics, "ads.example", Some([1; 32]), at(START + 25, 5));
    let change = analytics
        .set_policy(policy(3, DnsLevel::Counts, START + 25), at(START + 25, 10))
        .unwrap();
    assert!(!change.rose);
    let preview = analytics.preview();
    assert!(
        preview
            .buffered
            .iter()
            .all(|hour| hour.dns_domains().is_none())
    );
    assert!(preview.open.unwrap().dns_domains().is_none());
    // Off: nothing is kept.
    analytics.set_policy(policy(4, DnsLevel::Off, START + 25), at(START + 25, 20));
    let preview = analytics.preview();
    assert!(preview.buffered.is_empty() && preview.open.is_none());
}

#[test]
fn the_buffer_survives_a_restart_mid_hour() {
    let dir = std::env::temp_dir().join(format!(
        "acequia-analytics-{}-{}",
        std::process::id(),
        line!()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = StateDir::from(dir.clone());
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.follow(Some(state.clone()));
    analytics.set_policy(policy(1, DnsLevel::CountsAndDomains, 0), at(START, 0));
    analytics.tick(&stats(0, 0), at(START, 0));
    analytics.tick(&stats(4, 0), at(START + 1, 0));
    block(&analytics, "ads.example", Some([1; 32]), at(START + 1, 10));
    analytics.tick(&stats(9, 1), at(START + 1, 20));
    analytics.save();

    let restarted = collector(AnalyticsLimits::desktop());
    restarted.follow(Some(state));
    // A new resolver counts from zero.
    restarted.tick(&stats(2, 0), at(START + 1, 40));
    restarted.tick(&stats(2, 0), at(START + 2, 0));
    let report = restarted.next_report(Instant::now()).unwrap();
    assert_eq!(report.hours.len(), 2);
    let resumed = report.hours[1].dns().unwrap();
    assert_eq!(resumed.queries, 5 + 2, "the open hour resumed");
    assert_eq!(
        report.hours[1].dns_domains().unwrap().domains[0].name,
        "ads.example"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn allowed_domain_overrides_count_per_entry() {
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.set_policy(policy(1, DnsLevel::Counts, 0), SystemTime::now());
    let sink = analytics.sink();
    sink.overridden("cdn.example");
    sink.overridden("cdn.example");
    let open = analytics.preview().open.unwrap();
    assert_eq!(
        open.dns().unwrap().overrides,
        vec![OverrideCount {
            domain: "cdn.example".into(),
            hits: 2
        }]
    );
}

#[test]
fn the_sketch_reports_the_most_blocked_names() {
    let mut sketch = Sketch::default();
    for index in 0..300 {
        sketch.add(&format!("n{index}.example"), [0; 32]);
    }
    for _ in 0..50 {
        sketch.add("hot.example", [2; 32]);
    }
    let top = sketch.top();
    assert_eq!(top.len(), DOMAINS_MAX);
    assert_eq!(top[0].name, "hot.example");
    assert!(top[0].hits >= 50);
}

fn all_domains(version: u32, from_hour: u32) -> AnalyticsPolicy {
    use acequia_core::control::analytics::{DOMAIN_CONNECTIVITY, DOMAIN_POLICY, DOMAIN_TRAFFIC};
    let from = HourStamp(from_hour).start_secs();
    AnalyticsPolicy {
        domains: vec![
            DomainLevel {
                code: DOMAIN_CONNECTIVITY,
                level: 1,
                from,
            },
            DomainLevel {
                code: DOMAIN_TRAFFIC,
                level: TrafficLevel::CountsAndGroupPairs.code(),
                from,
            },
            DomainLevel {
                code: DOMAIN_POLICY,
                level: 1,
                from,
            },
        ],
        ..policy(version, DnsLevel::Off, from_hour)
    }
}

fn sample(identified: bool, drained: crate::engine::Drained) -> NetSample {
    NetSample {
        up: true,
        identified,
        locked: true,
        coordinator: None,
        dials: Some(acequia_ipc::Dials {
            direct: 2,
            relayed: 1,
            failed: 0,
        }),
        drops: Some(acequia_ipc::Drops::default()),
        gate_bytes: 300,
        paths: vec![
            (
                acequia_ipc::PeerPath::Direct,
                Some(Duration::from_micros(1_500)),
            ),
            (acequia_ipc::PeerPath::Relayed, None),
        ],
        drained: Some(drained),
        exit: ExitSample::default(),
    }
}

fn exit_and_inventory(version: u32, from_hour: u32) -> AnalyticsPolicy {
    use acequia_core::control::analytics::{DOMAIN_EXIT, DOMAIN_INVENTORY};
    let from = HourStamp(from_hour).start_secs();
    AnalyticsPolicy {
        domains: vec![
            DomainLevel {
                code: DOMAIN_EXIT,
                level: 1,
                from,
            },
            DomainLevel {
                code: DOMAIN_INVENTORY,
                level: 1,
                from,
            },
        ],
        ..policy(version, DnsLevel::Off, from_hour)
    }
}

#[test]
fn exit_nodes_inventory_and_starts_fill_their_sections() {
    use acequia_core::control::analytics::{
        COMPONENT_SERVICE, FORM_DESKTOP, OS_LINUX, PRODUCT_CLIENT, SCOPE_EXIT_SERVE, SCOPE_EXIT_USE,
    };
    use acequia_core::{DeviceId, LocalId, OrgId};
    let exit = DeviceId::new(OrgId::from([4; 32]), LocalId::from([9; 16]));
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.set_inventory(InventoryFacts {
        os: OS_LINUX,
        os_major: 6,
        form: FORM_DESKTOP,
        arch: "x86_64".to_owned(),
        client_version: "0.1.0".to_owned(),
        product: PRODUCT_CLIENT,
    });
    analytics.record_start(COMPONENT_SERVICE, &[]);
    analytics.set_policy(exit_and_inventory(1, START), at(START, 0));
    let using = ExitSample {
        using: Some(exit),
        ..ExitSample::default()
    };
    let serving = ExitSample {
        serving: true,
        users: 7,
        ..ExitSample::default()
    };
    let collecting = analytics.tick_net(
        &NetSample {
            exit: using,
            ..NetSample::default()
        },
        at(START, 0),
    );
    // Exit volumes come from the engine's traffic counters.
    assert!(collecting.traffic && !collecting.pairs && !collecting.policy);
    let drained = crate::engine::Drained {
        volumes: vec![
            (SCOPE_EXIT_USE, 1, false, 4_000, 4),
            (SCOPE_EXIT_USE, 1, true, 9_000, 6),
            (SCOPE_EXIT_SERVE, 2, true, 500, 5),
        ],
        ..crate::engine::Drained::default()
    };
    analytics.tick_net(
        &NetSample {
            exit: ExitSample {
                serving: true,
                ..using
            },
            drained: Some(drained),
            ..NetSample::default()
        },
        at(START, 1),
    );
    analytics.tick_net(
        &NetSample {
            exit: ExitSample {
                fallback: true,
                ..serving
            },
            ..NetSample::default()
        },
        at(START, 2),
    );
    analytics.tick_net(
        &NetSample {
            exit: ExitSample {
                held: true,
                ..ExitSample::default()
            },
            ..NetSample::default()
        },
        at(START, 3),
    );
    analytics.tick(&stats(0, 0), at(START + 1, 0));
    let hour = analytics.preview().buffered[0].clone();
    let used = hour.exit_use().expect("exit use");
    assert_eq!(used.exits.len(), 1);
    assert_eq!(used.exits[0].exit, exit);
    assert_eq!(used.exits[0].secs, 60);
    assert_eq!(
        (used.exits[0].bytes_out, used.exits[0].bytes_in),
        (4_000, 9_000)
    );
    assert_eq!((used.held_secs, used.fallbacks), (60, 1));
    let served = hour.exit_serving().expect("exit serving");
    assert_eq!(served.serving_secs, 120);
    assert_eq!(served.users_peak, 7);
    assert_eq!((served.bytes_in, served.packets), (500, 5));
    let facts = hour.inventory().expect("inventory");
    assert_eq!((facts.os, facts.os_major), (OS_LINUX, 6));
    let stability = hour.stability().expect("stability");
    assert_eq!(stability.starts, 1);
    assert_eq!(stability.client_version, "0.1.0");
    // Nothing of the connectivity or traffic domains, which are off.
    assert!(hour.connectivity().is_none() && hour.traffic().is_none());
    // Turning the exit domain off drops its sections from the buffer.
    let mut lowered = exit_and_inventory(2, START);
    lowered.domains[0].level = 0;
    analytics.set_policy(lowered, at(START + 1, 5));
    let hour = analytics.preview().buffered[0].clone();
    assert!(hour.exit_use().is_none() && hour.exit_serving().is_none());
    assert!(hour.inventory().is_some());
}

#[test]
fn connectivity_traffic_and_policy_fill_their_sections() {
    use acequia_core::control::analytics::{PROTOCOL_TCP, RuleHit, RuleTag, SCOPE_MESH};
    use acequia_core::{
        DeviceId, GroupId, InboundRule, LocalId, OrgId, PortRange, Protocol, RuleId, Subject,
    };
    let org = OrgId::from([4; 32]);
    let sender = DeviceId::new(org, LocalId::from([1; 16]));
    let inbound = InboundRule {
        from: Subject::Device(sender),
        protocol: Protocol::Tcp,
        ports: PortRange::single(8443),
    };
    let rule = RuleId::new(org, LocalId::from([2; 16]));
    let group = GroupId::new(org, LocalId::from([3; 16]));
    let analytics = collector(AnalyticsLimits::desktop());
    analytics.set_policy(all_domains(1, START), at(START, 0));
    analytics.set_rule_tags(&RuleTags {
        tags: vec![RuleTag { rule, inbound }],
    });
    let collecting = analytics.tick_net(
        &sample(true, crate::engine::Drained::default()),
        at(START, 0),
    );
    assert!(collecting.traffic && collecting.pairs && collecting.policy);
    let drained = crate::engine::Drained {
        volumes: vec![(SCOPE_MESH, PROTOCOL_TCP, true, 1_000, 10)],
        admitted_rule: 10,
        served: vec![(PROTOCOL_TCP, 8443, 3), (PROTOCOL_TCP, 40_000, 1)],
        rules: vec![(inbound, 3)],
        dropped: vec![(sender, PROTOCOL_TCP, 22, 4)],
        groups: vec![(group, 500, 2)],
        ..crate::engine::Drained::default()
    };
    analytics.tick_net(&sample(false, drained), at(START, 30));
    analytics.tick_net(
        &sample(true, crate::engine::Drained::default()),
        at(START, 40),
    );
    analytics.tick(&stats(0, 0), at(START + 1, 0));
    let hour = analytics.preview().buffered[0].clone();
    let conn = hour.connectivity().expect("connectivity");
    assert_eq!(conn.reconnects, 1);
    assert_eq!(conn.offline.iter().sum::<u32>(), 1);
    // One round trip per peer that has one, at most once a minute.
    assert_eq!(conn.rtt.iter().sum::<u32>(), 3);
    // A tick counts at most two minutes (a suspended host is not up).
    assert_eq!(conn.locked_secs, 240);
    let traffic = hour.traffic().expect("traffic");
    assert_eq!(traffic.admitted_rule, 10);
    assert_eq!(traffic.volumes[0].bytes, 1_000);
    let ports = hour.served_ports().expect("ports");
    // A port neither low nor named by a rule is `other` (zero).
    assert!(ports.ports.iter().any(|port| port.port == 8443));
    assert!(ports.ports.iter().any(|port| port.port == 0));
    assert_eq!(hour.group_pairs().expect("pairs").groups[0].bytes, 500);
    let policy_hour = hour.policy().expect("policy");
    assert_eq!(policy_hour.hits, vec![RuleHit { rule, flows: 3 }]);
    assert_eq!(policy_hour.dropped[0].device, sender);
    // Lowering traffic to counts drops the group pairs at once.
    let mut lowered = all_domains(2, START);
    lowered.domains[1].level = TrafficLevel::Counts.code();
    analytics.set_policy(lowered, at(START + 1, 5));
    let preview = analytics.preview();
    assert!(preview.buffered[0].group_pairs().is_none());
    assert!(preview.buffered[0].traffic().is_some());
}
