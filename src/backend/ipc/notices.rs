//! The coordinator's notices as the person reads them
//! (design/policy-editor.md 3.4): the text, where a tap leads, and whether
//! it goes to the OS or a snackbar.

use acequia_i18n::t;
use std::collections::HashMap;

use acequia_core::control::admin::{
    AccessEvent, AdminEvent, AskSubject, Notice as CoreNotice, WebhookPause,
};

use super::state::{Directory, Ids};
use crate::backend::clock::Clock;
use crate::backend::types::{Notice, NoticeChannel, provider_name};

/// Seconds a posture notice of one check is not repeated.
const POSTURE_QUIET_SECS: i64 = 24 * 60 * 60;

/// Posture notices already shown, by check, with when.
#[derive(Clone, Debug, Default)]
pub(super) struct PostureShown(HashMap<String, i64>);

impl PostureShown {
    /// Whether `checks` include one not shown in the last day; records them.
    fn fresh(&mut self, checks: &[String], now: i64) -> bool {
        let mut fresh = false;
        for check in checks {
            let last = self.0.get(check).copied();
            if last.is_none_or(|at| now.saturating_sub(at) >= POSTURE_QUIET_SECS) {
                self.0.insert(check.clone(), now);
                fresh = true;
            }
        }
        fresh
    }
}

fn notice(
    id: String,
    title: &str,
    body: String,
    action: Option<&str>,
    link: String,
    channel: NoticeChannel,
) -> Notice {
    Notice {
        id,
        title: title.to_owned(),
        body,
        action: action.map(str::to_owned),
        link,
        channel,
    }
}

/// The notice to show for `pushed`, if any. `PolicyChanged` shows
/// nothing: it only refreshes what the screens read.
pub(super) fn describe(
    pushed: &CoreNotice,
    dir: &Directory,
    ids: &mut Ids,
    shown: &mut PostureShown,
    now: i64,
) -> Option<Notice> {
    match pushed {
        CoreNotice::Admin(event) => Some(admin(event, dir, ids)),
        CoreNotice::Access(event) => access(event, dir, shown, now),
        CoreNotice::PolicyChanged { .. } => None,
    }
}

fn admin(event: &AdminEvent, dir: &Directory, ids: &mut Ids) -> Notice {
    match event {
        AdminEvent::AskCreated {
            id,
            author,
            subject,
        } => {
            let name = dir.user_name(*author);
            notice(
                format!("ask:{}", ids.ask(*id).0),
                t!("asks-notice-new"),
                match subject {
                    AskSubject::Device(device) => t!(
                        "asks-notice-device",
                        name = name,
                        device = dir.device_name(*device)
                    ),
                    AskSubject::Domain(domain) => {
                        t!("asks-notice-domain", name = name, domain = domain)
                    }
                },
                Some(t!("notices-review")),
                "acequia://asks".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::AskAnswered {
            id,
            subject,
            granted,
            reason,
        } => {
            // Members cannot look a device's name up.
            let subject = match subject {
                AskSubject::Device(_) => t!("asks-your-device").to_owned(),
                AskSubject::Domain(domain) => domain.clone(),
            };
            notice(
                format!("ask:{}", ids.ask(*id).0),
                if *granted {
                    t!("asks-notice-granted")
                } else {
                    t!("asks-notice-refused")
                },
                if reason.is_empty() {
                    subject
                } else {
                    t!(
                        "asks-notice-with-reason",
                        subject = subject,
                        reason = reason
                    )
                },
                Some(t!("notices-view")),
                "acequia://asks/mine".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::ScimFailing { provider, .. } => notice(
            "scim".to_owned(),
            t!("scim-notice-failing"),
            t!(
                "scim-notice-failing-body",
                provider = provider_name(*provider)
            ),
            Some(t!("notices-review")),
            "acequia://integrations/scim".to_owned(),
            NoticeChannel::Os,
        ),
        AdminEvent::RequestCreated {
            id,
            author,
            summary,
        } => {
            let local = ids.request(*id).0;
            notice(
                format!("request:{local}"),
                t!("notices-change-request"),
                t!(
                    "notices-asks",
                    value = dir.user_name(*author),
                    summary = summary
                ),
                Some(t!("notices-review")),
                format!("acequia://requests/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::RequestDecided {
            id,
            approved,
            by,
            reason,
            version,
        } => {
            let local = ids.request(*id).0;
            let by = dir.user_name(*by);
            let (title, body) = if *approved {
                (
                    t!("notices-request-approved"),
                    version.map_or_else(
                        || t!("notices-approved-your-change", by = by),
                        |v| t!("notices-approved-your-change-it-s-applied", by = by, v = v),
                    ),
                )
            } else if reason.is_empty() {
                (
                    t!("notices-request-rejected"),
                    t!("notices-rejected-your-change", by = by),
                )
            } else {
                (
                    t!("notices-request-rejected"),
                    t!("notices-rejected-your-change-2", by = by, reason = reason),
                )
            };
            notice(
                format!("request:{local}"),
                title,
                body,
                Some(t!("notices-view")),
                format!("acequia://requests/{local}"),
                NoticeChannel::Adaptive,
            )
        }
        AdminEvent::RequestStale { id, changed_in } => {
            let local = ids.request(*id).0;
            notice(
                format!("request:{local}"),
                t!("notices-your-request-is-out-of-date"),
                t!(
                    "notices-rule-changed-in-v-update-it",
                    changed_in = changed_in
                ),
                Some(t!("notices-update")),
                format!("acequia://requests/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::RequestExpired { id } => {
            let local = ids.request(*id).0;
            notice(
                format!("request:{local}"),
                t!("notices-your-change-request-expired"),
                String::new(),
                Some(t!("notices-view")),
                format!("acequia://requests/{local}"),
                NoticeChannel::Snackbar,
            )
        }
        AdminEvent::ExitNodeAdvertised { device, region } => {
            let local = ids.device(*device).0;
            let name = dir.device_name(*device);
            notice(
                format!("exit:{local}"),
                t!("notices-new-exit-node-to-approve"),
                t!(
                    "notices-offers-way-out-to-internet-from",
                    name = name,
                    region = region
                ),
                Some(t!("notices-review")),
                "acequia://exit-nodes".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::ExitNodeDown { device } => {
            let local = ids.device(*device).0;
            let name = dir.device_name(*device);
            notice(
                format!("exit:{local}"),
                &t!("notices-offline", name = name),
                t!("notices-exit-node-isn-t-responding").to_owned(),
                Some(t!("notices-view")),
                "acequia://exit-nodes".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::ExitNodeUp { device } => {
            let local = ids.device(*device).0;
            let name = dir.device_name(*device);
            notice(
                format!("exit:{local}"),
                &t!("notices-is-back", name = name),
                t!("notices-exit-node-is-responding-again").to_owned(),
                None,
                "acequia://exit-nodes".to_owned(),
                NoticeChannel::Adaptive,
            )
        }
        AdminEvent::DeviceAwaitingApproval {
            device,
            name,
            owner,
        } => {
            let local = ids.device(*device).0;
            notice(
                format!("approval:{local}"),
                t!("notices-device-to-approve"),
                t!(
                    "notices-from-is-waiting-for-approval",
                    name = name,
                    value = dir.user_name(*owner)
                ),
                Some(t!("notices-review")),
                "acequia://approvals".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::TokenWithoutExpiry { token, name, by } => {
            let local = ids.token(*token).0;
            notice(
                format!("token:{local}"),
                t!("notices-token-without-expiry"),
                t!(
                    "notices-created-which-never-expires",
                    value = dir.user_name(*by),
                    name = name
                ),
                Some(t!("notices-view")),
                format!("acequia://integrations/tokens/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::WebhookFailing {
            webhook,
            name,
            status,
            ..
        } => {
            let local = ids.webhook(*webhook).0;
            notice(
                format!("webhook:{local}"),
                &t!("notices-is-failing", name = name),
                match status {
                    Some(status) => t!("notices-it-has-answered-for-1-hour", status = status),
                    None => t!("notices-it-hasn-t-answered-for-1").to_owned(),
                },
                Some(t!("notices-see-deliveries")),
                format!("acequia://integrations/webhooks/{local}/deliveries"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::WebhookPaused {
            webhook,
            name,
            pause,
        } => {
            let local = ids.webhook(*webhook).0;
            notice(
                format!("webhook:{local}"),
                &t!("notices-paused", name = name),
                match pause {
                    WebhookPause::Gone => {
                        t!("notices-receiver-answered-410-it-no-longer").to_owned()
                    }
                    WebhookPause::Failing { .. } | WebhookPause::Manual => {
                        t!("notices-it-failed-for-3-days-events").to_owned()
                    }
                },
                Some(t!("notices-view")),
                format!("acequia://integrations/webhooks/{local}"),
                NoticeChannel::Os,
            )
        }
    }
}

fn access(
    event: &AccessEvent,
    dir: &Directory,
    shown: &mut PostureShown,
    now: i64,
) -> Option<Notice> {
    match event {
        AccessEvent::PostureFailing { checks, .. } => {
            let names: Vec<String> = checks
                .iter()
                .map(|check| super::convert::app_check(*check).phrase().to_owned())
                .collect();
            if !shown.fresh(&names, now) {
                return None;
            }
            Some(notice(
                "posture:self".to_owned(),
                t!("notices-requirement-is-missing"),
                t!(
                    "notices-without-you-lose-access-to-rule",
                    value = names.join(t!("notices-or"))
                ),
                Some(t!("notices-how-to-fix-it")),
                "acequia://posture".to_owned(),
                NoticeChannel::Os,
            ))
        }
        AccessEvent::PostureOk => Some(notice(
            "posture:self".to_owned(),
            t!("notices-you-meet-requirements-now"),
            String::new(),
            None,
            "acequia://posture".to_owned(),
            NoticeChannel::Snackbar,
        )),
        AccessEvent::AccessRevoked { peer } => Some(notice(
            "access:self".to_owned(),
            t!("notices-your-access-changed"),
            t!(
                "notices-you-can-no-longer-access",
                value = dir.device_name(*peer)
            ),
            Some(t!("notices-see-details")),
            "acequia://network".to_owned(),
            NoticeChannel::Os,
        )),
        AccessEvent::ScheduleEnding { .. } => Some(notice(
            "access:self".to_owned(),
            t!("notices-your-access-ends-soon"),
            t!("notices-connections-of-scheduled-rule-are-cut").to_owned(),
            None,
            "acequia://network".to_owned(),
            NoticeChannel::Os,
        )),
        AccessEvent::DeviceApproved => Some(notice(
            "approval:self".to_owned(),
            t!("notices-device-approved"),
            t!("notices-admin-approved-this-device-you-re").to_owned(),
            None,
            "acequia://network".to_owned(),
            NoticeChannel::Adaptive,
        )),
        AccessEvent::DeviceRejected => Some(notice(
            "approval:self".to_owned(),
            t!("notices-device-rejected"),
            t!("notices-admin-rejected-this-device").to_owned(),
            None,
            "acequia://network".to_owned(),
            NoticeChannel::Os,
        )),
    }
}

/// Q23: the organization starts collecting more on this device; told with
/// what it adds and the time each part starts. Lowerings say nothing.
pub(super) fn analytics(
    change: &acequia_ipc::analytics::AnalyticsChange,
    now: i64,
) -> Option<Notice> {
    if !change.rose {
        return None;
    }
    let policy = &change.policy;
    Some(notice(
        format!("analytics-{}", policy.version),
        t!("analytics-notice-title"),
        crate::backend::types::rise_text(policy, now),
        Some(t!("analytics-notice-action")),
        "acequia://analytics/privacy".to_owned(),
        NoticeChannel::Os,
    ))
}

/// A list of the organization blocked a name, and it says so, and when it
/// is over (`until`).
pub(super) fn name_blocked(
    blocked: &acequia_ipc::dns_history::BlockedByList,
    until: Option<i64>,
) -> Notice {
    let list = &blocked.list;
    let mut body = if list.reason.is_empty() {
        t!("dns-notice-list", list = list.name)
    } else {
        list.reason.clone()
    };
    if let Some(until) = until {
        if !body.ends_with(['.', '!', '?']) {
            body.push('.');
        }
        body.push(' ');
        body.push_str(&Clock::device().back(until));
        body.push('.');
    }
    notice(
        format!("dns:{}", blocked.name),
        &t!("dns-notice-blocked", domain = blocked.name),
        body,
        list.requests.then(|| t!("dns-notice-ask")),
        if list.requests {
            format!("acequia://dns/ask/{}", blocked.name)
        } else {
            "acequia://dns".to_owned()
        },
        // Android runs the tunnel in a process that outlives the app.
        if cfg!(target_os = "android") {
            NoticeChannel::Tunnel
        } else {
            NoticeChannel::Os
        },
    )
}

/// The organization asks this device's person to sign in again.
pub(super) fn reauthentication(state: crate::backend::types::Reauthentication) -> Notice {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or(0);
    let days = state
        .due
        .map_or(0, |due| due.saturating_sub(now).max(0) / 86_400);
    let title = if state.expired {
        t!("reauth-access-expired").to_owned()
    } else {
        t!("reauth-access-expires-in", days = days)
    };
    let body = match (state.expired, state.sign_in) {
        (true, true) => t!("reauth-sign-in-to-return"),
        (true, false) => t!("reauth-admin-has-to-renew"),
        (false, true) => t!("reauth-sign-in-to-keep"),
        (false, false) => t!("reauth-ask-admin-before"),
    };
    notice(
        "reauth".to_owned(),
        &title,
        body.to_owned(),
        state.sign_in.then(|| t!("reauth-sign-in")),
        if state.sign_in {
            "acequia://sign-in-again".to_owned()
        } else {
            "acequia://network".to_owned()
        },
        NoticeChannel::Os,
    )
}

/// This device's person was suspended, or no longer is.
pub(super) fn suspension(state: crate::backend::types::Suspension) -> Notice {
    let (title, body) = if state.suspended {
        (
            t!("suspended-access-suspended"),
            t!("suspended-ask-an-administrator"),
        )
    } else {
        (
            t!("suspended-access-restored"),
            t!("suspended-back-in-the-network"),
        )
    };
    notice(
        "suspended".to_owned(),
        title,
        body.to_owned(),
        None,
        "acequia://network".to_owned(),
        NoticeChannel::Os,
    )
}

#[cfg(test)]
mod tests {
    use acequia_core::control::admin::AdminEvent;
    use acequia_core::{ChangeRequestId, LocalId, OrgId, PostureCheck, UserId};

    use super::*;

    #[test]
    fn a_rise_names_every_domain_that_starts() {
        use acequia_core::control::analytics::{
            AnalyticsPolicy, DOMAIN_CONNECTIVITY, DOMAIN_DNS, DomainLevel,
        };
        acequia_i18n::set_thread_language(Some(acequia_i18n::Lang::Es));
        let entry = |code, from| DomainLevel {
            code,
            level: 1,
            from,
        };
        let change = |rose| acequia_ipc::analytics::AnalyticsChange {
            policy: AnalyticsPolicy {
                domains: vec![entry(DOMAIN_DNS, 0), entry(DOMAIN_CONNECTIVITY, 7_200)],
                ..AnalyticsPolicy::default()
            },
            rose,
        };
        let told = analytics(&change(true), 3_600).expect("a rise is told");
        assert_eq!(
            told.body,
            "Desde el 1 de ene. a las 02:00 UTC: conectividad."
        );
        assert!(analytics(&change(false), 3_600).is_none());
    }

    #[test]
    fn a_blocked_name_is_explained_and_asked_for_where_its_list_allows() {
        use acequia_ipc::dns_history::{BlockedByList, DnsListInfo};
        acequia_i18n::set_thread_language(Some(acequia_i18n::Lang::Es));
        let mut blocked = BlockedByList {
            name: "facebook.com".to_owned(),
            list: DnsListInfo {
                name: "Redes sociales".to_owned(),
                reason: String::new(),
                requests: true,
            },
        };
        let told = name_blocked(&blocked, None);
        assert_eq!(
            told.title,
            "facebook.com está bloqueado por tu organización"
        );
        assert_eq!(told.body, "Motivo: Redes sociales.");
        assert_eq!(told.action.as_deref(), Some("Solicitar desbloqueo"));
        assert_eq!(told.link, "acequia://dns/ask/facebook.com");
        blocked.list.requests = false;
        blocked.list.reason = "En horario de trabajo no".to_owned();
        let told = name_blocked(&blocked, Some(Clock::device().now() + 60 * 86_400));
        assert!(
            told.body
                .starts_with("En horario de trabajo no. Vuelve el "),
            "{}",
            told.body
        );
        assert_eq!((told.action, told.link.as_str()), (None, "acequia://dns"));
    }

    #[test]
    fn notices_follow_the_design_table() {
        let dir = Directory::default();
        let mut ids = Ids::default();
        let mut shown = PostureShown::default();
        let org = OrgId::from([1; 32]);
        let id = ChangeRequestId::new(org, LocalId::from([2; 16]));
        let created = describe(
            &CoreNotice::Admin(AdminEvent::RequestCreated {
                id,
                author: UserId::new(org, LocalId::from([3; 16])),
                summary: "activar una regla".to_owned(),
            }),
            &dir,
            &mut ids,
            &mut shown,
            0,
        )
        .unwrap();
        assert_eq!(created.channel, NoticeChannel::Os);
        assert_eq!(created.id, "request:1");
        assert_eq!(created.link, "acequia://requests/1");
        let decided = describe(
            &CoreNotice::Admin(AdminEvent::RequestDecided {
                id,
                approved: true,
                by: UserId::new(org, LocalId::from([4; 16])),
                reason: String::new(),
                version: Some(17),
            }),
            &dir,
            &mut ids,
            &mut shown,
            0,
        )
        .unwrap();
        assert_eq!(decided.channel, NoticeChannel::Adaptive);
        assert!(decided.body.ends_with("v17."), "{}", decided.body);
        assert!(
            describe(
                &CoreNotice::PolicyChanged { version: 3 },
                &dir,
                &mut ids,
                &mut shown,
                0
            )
            .is_none()
        );

        // Posture: once per check and day.
        let failing = CoreNotice::Access(AccessEvent::PostureFailing {
            checks: vec![PostureCheck::DiskEncrypted],
            rule: None,
        });
        assert!(describe(&failing, &dir, &mut ids, &mut shown, 100).is_some());
        assert!(describe(&failing, &dir, &mut ids, &mut shown, 200).is_none());
        assert!(
            describe(
                &failing,
                &dir,
                &mut ids,
                &mut shown,
                100 + POSTURE_QUIET_SECS
            )
            .is_some()
        );
    }
}
