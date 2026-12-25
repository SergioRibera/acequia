//! What the organization collects from this device, in plain words: one
//! entry per domain of its policy, each with the time it starts.

use acequia_core::control::analytics::{
    AnalyticsPolicy, DOMAIN_CONNECTIVITY, DOMAIN_DNS, DOMAIN_EXIT, DOMAIN_INVENTORY, DOMAIN_POLICY,
    DOMAIN_TRAFFIC, DnsLevel, TrafficLevel,
};
use acequia_i18n::t;

use super::date_hour;

/// A domain of statistics and how much of it is collected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectedDomain {
    /// Lookups and blocks, and the blocked names at the higher level.
    Dns(DnsLevel),
    /// Time online, paths and round trips.
    Connectivity,
    /// Volumes and served ports, and bytes between groups at the higher
    /// level.
    Traffic(TrafficLevel),
    /// Connections each access rule admitted and the devices refused.
    Policy,
    /// Exit nodes used and served.
    Exit,
    /// What the device is and how often it crashed.
    Inventory,
}

impl CollectedDomain {
    /// The domain of a policy entry; `None` when it is off, or is one
    /// this version does not know and so sends nothing of.
    const fn of(code: u16, level: u8) -> Option<Self> {
        if level == 0 {
            return None;
        }
        match code {
            DOMAIN_DNS => Some(Self::Dns(DnsLevel::from_code(level))),
            DOMAIN_CONNECTIVITY => Some(Self::Connectivity),
            DOMAIN_TRAFFIC => Some(Self::Traffic(TrafficLevel::from_code(level))),
            DOMAIN_POLICY => Some(Self::Policy),
            DOMAIN_EXIT => Some(Self::Exit),
            DOMAIN_INVENTORY => Some(Self::Inventory),
            _ => None,
        }
    }

    /// Its name inside a sentence.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Dns(level) if level.domains() => t!("collected-name-dns-domains"),
            Self::Dns(_) => t!("collected-name-dns"),
            Self::Connectivity => t!("collected-name-connectivity"),
            Self::Traffic(level) if level.group_pairs() => t!("collected-name-traffic-groups"),
            Self::Traffic(_) => t!("collected-name-traffic"),
            Self::Policy => t!("collected-name-policy"),
            Self::Exit => t!("collected-name-exit"),
            Self::Inventory => t!("collected-name-inventory"),
        }
    }

    /// Its title on a card.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::Dns(_) => t!("collected-title-dns"),
            Self::Connectivity => t!("collected-title-connectivity"),
            Self::Traffic(_) => t!("collected-title-traffic"),
            Self::Policy => t!("collected-title-policy"),
            Self::Exit => t!("collected-title-exit"),
            Self::Inventory => t!("collected-title-inventory"),
        }
    }

    /// What it holds, in a sentence or two.
    #[must_use]
    pub fn detail(self) -> &'static str {
        match self {
            Self::Dns(level) if level.domains() => t!("collected-detail-dns-domains"),
            Self::Dns(_) => t!("collected-detail-dns"),
            Self::Connectivity => t!("collected-detail-connectivity"),
            Self::Traffic(level) if level.group_pairs() => t!("collected-detail-traffic-groups"),
            Self::Traffic(_) => t!("collected-detail-traffic"),
            Self::Policy => t!("collected-detail-policy"),
            Self::Exit => t!("collected-detail-exit"),
            Self::Inventory => t!("collected-detail-inventory"),
        }
    }
}

/// One domain the organization collects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Collected {
    /// The domain and its level.
    pub domain: CollectedDomain,
    /// Unix seconds from which the level applies.
    pub from: i64,
}

impl Collected {
    /// "Desde el …", or "Empieza el …" when `now` is before it.
    #[must_use]
    pub fn since(&self, now: i64) -> String {
        if self.from > now {
            t!("collected-starts", when = date_hour(self.from))
        } else {
            t!("collected-since", when = date_hour(self.from))
        }
    }
}

/// Every domain `policy` collects, in the order the settings list them.
#[must_use]
pub fn collected(policy: &AnalyticsPolicy) -> Vec<Collected> {
    let mut domains = policy.domains.clone();
    domains.sort_by_key(|domain| domain.code);
    domains
        .iter()
        .filter_map(|entry| {
            Some(Collected {
                domain: CollectedDomain::of(entry.code, entry.level)?,
                from: entry.from,
            })
        })
        .collect()
}

/// "a, b y c".
fn listed(names: &[&'static str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => t!("list-and", rest = rest.join(", "), last = last),
    }
}

/// Everything `policy` collects, as part of a sentence.
#[must_use]
pub fn collected_text(policy: &AnalyticsPolicy) -> String {
    let names: Vec<_> = collected(policy)
        .iter()
        .map(|entry| entry.domain.name())
        .collect();
    listed(&names)
}

/// What a rise announced at `now` adds: the domains still to start, each
/// under its own time.
///
/// When none is (the device heard of it late, or only
/// per-device storage was turned on), all of them with the time each
/// started.
#[must_use]
pub fn rise_text(policy: &AnalyticsPolicy, now: i64) -> String {
    let all = collected(policy);
    let mut told: Vec<Collected> = all.iter().copied().filter(|e| e.from > now).collect();
    if told.is_empty() {
        told = all;
    }
    told.sort_by_key(|entry| entry.from);
    let mut sentences: Vec<String> = told
        .chunk_by(|a, b| a.from == b.from)
        .filter_map(|group| {
            let names: Vec<_> = group.iter().map(|entry| entry.domain.name()).collect();
            let from = group.first()?.from;
            Some(t!(
                "analytics-notice-body",
                when = date_hour(from),
                what = listed(&names)
            ))
        })
        .collect();
    if policy.per_device {
        sentences.push(t!("collected-per-device").to_owned());
    }
    if policy.shows_few() {
        sentences.push(t!("collected-shows-few").to_owned());
    }
    sentences.join(" ")
}

#[cfg(test)]
mod tests {
    use acequia_core::control::analytics::{DomainLevel, SHOWS_FEW};
    use acequia_i18n::{Lang, set_thread_language};

    use super::*;

    /// 22 de dic. de 2026, 10:00 UTC.
    const NOW: i64 = 1_797_933_600;

    fn policy(domains: &[(u16, u8, i64)]) -> AnalyticsPolicy {
        AnalyticsPolicy {
            domains: domains
                .iter()
                .map(|&(code, level, from)| DomainLevel { code, level, from })
                .collect(),
            ..AnalyticsPolicy::default()
        }
    }

    #[test]
    fn every_enabled_domain_is_named() {
        set_thread_language(Some(Lang::Es));
        let all = policy(&[
            (DOMAIN_DNS, 1, NOW),
            (DOMAIN_CONNECTIVITY, 1, NOW),
            (DOMAIN_TRAFFIC, 2, NOW),
            (DOMAIN_POLICY, 1, NOW),
            (DOMAIN_EXIT, 1, NOW),
            (DOMAIN_INVENTORY, 1, NOW),
        ]);
        assert_eq!(
            collected_text(&all),
            "filtro DNS (recuentos), conectividad, tráfico (recuentos y entre grupos), \
             reglas de acceso, exit nodes y datos del equipo"
        );
        // Off domains and ones this version does not know are not named.
        let some = policy(&[(DOMAIN_DNS, 0, NOW), (DOMAIN_EXIT, 1, NOW), (99, 1, NOW)]);
        assert_eq!(collected_text(&some), "exit nodes");
    }

    #[test]
    fn a_rise_names_what_starts_and_when_each_starts() {
        set_thread_language(Some(Lang::Es));
        let mut rise = policy(&[
            (DOMAIN_DNS, 1, NOW - 86_400),
            (DOMAIN_CONNECTIVITY, 1, NOW + 3_600),
            (DOMAIN_TRAFFIC, 2, NOW + 25 * 3_600),
            (DOMAIN_INVENTORY, 1, NOW + 3_600),
        ]);
        assert_eq!(
            rise_text(&rise, NOW),
            "Desde el 22 de dic. a las 11:00 UTC: conectividad y datos del equipo. \
             Desde el 23 de dic. a las 11:00 UTC: tráfico (recuentos y entre grupos)."
        );
        // Heard of after it all started: everything, with its own time.
        rise.per_device = true;
        let late = rise_text(&rise, NOW + 48 * 3_600);
        assert!(
            late.starts_with("Desde el 21 de dic. a las 10:00 UTC: filtro DNS (recuentos)."),
            "{late}"
        );
        assert!(
            late.ends_with("Se guardan también por dispositivo."),
            "{late}"
        );
        // Not a domain, but members are told of it.
        rise.domains.push(DomainLevel {
            code: SHOWS_FEW,
            level: 1,
            from: 0,
        });
        assert_eq!(collected(&rise).len(), 4);
        let few = rise_text(&rise, NOW);
        assert!(
            few.ends_with("Se muestran cifras de una o dos personas."),
            "{few}"
        );
    }
}
