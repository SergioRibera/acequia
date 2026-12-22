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
    let source = BlockSource::List("https://lists.example".into());
    analytics.blocked(&BlockEvent {
        name,
        source: &source,
        pin: pin.as_ref(),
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
