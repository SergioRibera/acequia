//! Screens do not move once something is drawn: every text keeps the
//! place it first appeared at until the screen settles.

use std::time::Duration;

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;

use super::common::Frame;
use super::{Harness, Opts};

/// A text that moved after it was first drawn: where it was, where it
/// settled.
type Jump = (String, (f64, f64), (f64, f64));

/// Texts that moved after they were first drawn.
fn jumps(frames: &[Frame], settled: &Frame) -> Vec<Jump> {
    let mut out = Vec::new();
    for (at, (text, x, y)) in settled.iter().enumerate() {
        // Texts drawn more than once are told apart by order.
        let nth = settled[..at].iter().filter(|(t, ..)| t == text).count();
        let count = settled.iter().filter(|(t, ..)| t == text).count();
        for frame in frames {
            // Only frames showing that text as often as the settled one.
            if frame.iter().filter(|(t, ..)| t == text).count() != count {
                continue;
            }
            let Some((_, fx, fy)) = frame.iter().filter(|(t, ..)| t == text).nth(nth) else {
                continue;
            };
            if (fx - x).abs() > 0.5 || (fy - y).abs() > 0.5 {
                out.push((text.clone(), (*fx, *fy), (*x, *y)));
                break;
            }
        }
    }
    out
}

fn screens() -> Vec<(Scenario, Tab, Route)> {
    use Route::*;
    let admin = |r| (Scenario::SoleAdmin, Tab::Admin, r);
    let mut out = vec![
        (Scenario::SoleAdmin, Tab::Network, Network),
        (Scenario::SoleAdmin, Tab::Dns, Dns),
        (Scenario::SoleAdmin, Tab::Settings, Settings),
        (Scenario::SoleAdmin, Tab::Network, ExitNode),
        (Scenario::SoleAdmin, Tab::Settings, Account),
        (Scenario::SoleAdmin, Tab::Settings, MyDevices),
        (Scenario::SoleAdmin, Tab::Settings, Diagnostics),
        (Scenario::SoleAdmin, Tab::Dns, DnsHistory),
        (Scenario::SoleAdmin, Tab::Network, Networks),
        (Scenario::SoleAdmin, Tab::Settings, SignInAgain),
    ];
    out.extend(
        [
            Admin,
            Approvals,
            Invites,
            NewInvite,
            Users,
            Groups,
            Rules,
            Requests,
            History,
            Roles,
            ExitNodes,
            Shares,
            DnsAdmin,
            AddDnsList,
            DnsLists,
            DnsRule,
            PickDnsLists,
            PickDnsNames,
            PickDnsSchedule,
            PickDnsUntil,
            PickDnsPerson,
            DnsFilterLock,
            DnsExplain,
            Infrastructure,
            Identity,
            OrgSettings,
            ReauthSettings,
            Integrations,
            Tokens,
            Webhooks,
            Analytics,
            AnalyticsDns,
            AnalyticsDomains,
            AnalyticsFilters,
            AnalyticsSettings,
            AnalyticsExport,
            AnalyticsSent,
            AnalyticsPrivacy,
            AnalyticsConnectivity,
            AnalyticsTraffic,
            AnalyticsRules,
            AnalyticsAlerts,
            AnalyticsCollect,
            AnalyticsExits,
            AnalyticsPosture,
            AnalyticsEnrollment,
            AnalyticsAdministration,
            AnalyticsIntegrations,
        ]
        .into_iter()
        .map(admin),
    );
    out
}

#[test]
fn screens_keep_their_layout_from_the_first_frame() {
    let mut report = Vec::new();
    // Answers at once, and slower than a frame as a service or a
    // coordinator answers.
    for (latency, frames) in [(0, 30), (30, 90)] {
        for form in [FormFactor::Phone, FormFactor::Tray] {
            for (scenario, tab, route) in screens() {
                let opts = Opts {
                    mock: MockConfig::default()
                        .scenario(scenario)
                        .latency(Duration::from_millis(latency)),
                    start: Some((tab, route.clone())),
                    form,
                    ..Opts::default()
                };
                let (mut h, frames) = Harness::recorded(opts, frames);
                h.wait(2 * latency + 20);
                let settled = h.frame();
                let moved = jumps(&frames, &settled);
                if !moved.is_empty() {
                    let first = frames
                        .iter()
                        .find(|f| f.iter().any(|(t, ..)| *t == moved[0].0));
                    let late: Vec<&str> = settled
                        .iter()
                        .filter(|(t, ..)| first.is_some_and(|f| !f.iter().any(|(ft, ..)| ft == t)))
                        .map(|(t, ..)| t.as_str())
                        .take(6)
                        .collect();
                    report.push(format!(
                        "{latency} ms {form:?} {route:?}: {:?}, appeared later: {late:?}",
                        &moved[..moved.len().min(3)]
                    ));
                }
                assert!(
                    !settled.is_empty(),
                    "{form:?} {route:?} never drew anything"
                );
            }
        }
    }
    assert!(report.is_empty(), "{}", report.join("\n"));
}
