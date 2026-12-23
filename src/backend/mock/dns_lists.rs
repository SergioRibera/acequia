//! The mock organization's DNS block lists and what each group filters.

use std::collections::BTreeMap;

use acequia_core::{BlocklistFormat, LocalId, OrgId};

use super::{MockWorld, World};
use crate::backend::BackendError;
use crate::backend::types::{
    Ago, DNS_LIST_PRESETS, DnsGroup, DnsGroupFilter, DnsGroupRow, DnsList, DnsListId,
    DnsListProblem, DnsListSource, DnsListSpec, GroupId, PickedText,
};

/// Domains the group of the boards always lets through.
const ALLOWED: [&str; 3] = [
    "cdn.segment.example",
    "status.vendor.example",
    "pay.example",
];

/// The lists, and the filter of each group that has one.
#[derive(Debug)]
pub(super) struct DnsLists {
    lists: Vec<DnsList>,
    filters: BTreeMap<u32, DnsGroupFilter>,
    /// Groups whose lists come from a profile.
    profiles: BTreeMap<u32, &'static str>,
    next: u8,
}

fn id(n: u8) -> DnsListId {
    DnsListId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
}

fn preset(n: u8, key: &str, name: &str, reason: &str, people: bool, hours: u64) -> Option<DnsList> {
    let preset = DNS_LIST_PRESETS.iter().find(|preset| preset.key == key)?;
    Some(DnsList {
        id: id(n),
        spec: DnsListSpec {
            name: name.into(),
            reason: reason.into(),
            source: DnsListSource::Url(preset.url.into()),
            format: preset.format,
            notify: people,
            requests: people,
        },
        rules: Some(u64::from(preset.rules)),
        changed: Some(Ago(hours * 3_600)),
        problem: None,
        groups: Vec::new(),
    })
}

impl Default for DnsLists {
    fn default() -> Self {
        let mut lists: Vec<DnsList> = [
            preset(1, "ads-balanced", "Publicidad y rastreo", "", false, 5),
            preset(
                2,
                "threats",
                "Amenazas",
                "Sitios que roban datos o instalan programas",
                false,
                5,
            ),
            preset(
                3,
                "social",
                "Redes sociales",
                "No se usan en las computadoras de la oficina",
                true,
                29,
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        lists.push(DnsList {
            id: id(4),
            spec: DnsListSpec {
                name: "Bloqueos de la oficina".into(),
                reason: String::new(),
                source: DnsListSource::File {
                    blake3: [4; 32],
                    name: "oficina.txt".into(),
                },
                format: BlocklistFormat::Domains,
                notify: true,
                requests: true,
            },
            rules: Some(42),
            changed: Some(Ago(6 * 86_400)),
            problem: None,
            groups: Vec::new(),
        });
        let filter = |ids: &[u8], block_doh| DnsGroupFilter {
            lists: ids.iter().map(|n| id(*n)).collect(),
            block_doh,
        };
        Self {
            lists,
            filters: BTreeMap::from([
                (10, filter(&[1, 2], true)),
                (15, filter(&[2, 3], false)),
                (18, filter(&[2], false)),
                (19, filter(&[1, 2, 3], true)),
            ]),
            profiles: BTreeMap::from([(10, "Estricto")]),
            next: 5,
        }
    }
}

fn gone() -> BackendError {
    BackendError::Refused("esa lista ya no existe".into())
}

impl DnsLists {
    /// The lists with the groups that apply each.
    pub(super) fn all(&self, name: impl Fn(GroupId) -> String) -> Vec<DnsList> {
        self.lists
            .iter()
            .map(|list| DnsList {
                groups: self
                    .filters
                    .iter()
                    .filter(|(_, filter)| filter.lists.contains(&list.id))
                    .map(|(group, _)| (GroupId(*group), name(GroupId(*group))))
                    .collect(),
                ..list.clone()
            })
            .collect()
    }

    pub(super) fn save(
        &mut self,
        list: Option<DnsListId>,
        mut spec: DnsListSpec,
        file: Option<PickedText>,
    ) -> Result<(), BackendError> {
        let taken = self.lists.iter().any(|other| {
            Some(other.id) != list && other.spec.name.eq_ignore_ascii_case(&spec.name)
        });
        if taken {
            return Err(BackendError::Refused("ese nombre ya está en uso".into()));
        }
        let mut rules = None;
        if let Some(file) = file {
            rules = Some(
                String::from_utf8_lossy(&file.content)
                    .lines()
                    .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
                    .count()
                    .try_into()
                    .unwrap_or(u64::MAX),
            );
            spec.source = DnsListSource::File {
                blake3: [9; 32],
                name: file.name,
            };
        }
        if let Some(list) = list {
            let found = self
                .lists
                .iter_mut()
                .find(|other| other.id == list)
                .ok_or_else(gone)?;
            if found.spec.source != spec.source {
                found.rules = rules;
                found.changed = rules.map(|_| Ago(0));
            }
            found.spec = spec;
        } else {
            self.lists.push(DnsList {
                id: id(self.next),
                spec,
                rules,
                changed: rules.map(|_| Ago(0)),
                problem: None,
                groups: Vec::new(),
            });
            self.next += 1;
        }
        Ok(())
    }

    pub(super) fn delete(&mut self, list: DnsListId) -> Result<(), BackendError> {
        if self
            .filters
            .values()
            .any(|filter| filter.lists.contains(&list))
        {
            return Err(BackendError::Refused("hay grupos que la usan".into()));
        }
        let before = self.lists.len();
        self.lists.retain(|other| other.id != list);
        if self.lists.len() == before {
            return Err(gone());
        }
        Ok(())
    }

    pub(super) fn refresh(&mut self, list: DnsListId) {
        if let Some(found) = self.lists.iter_mut().find(|other| other.id == list) {
            found.problem = None;
            found.changed = Some(Ago(0));
        }
    }

    pub(super) fn filter(&mut self, group: GroupId, filter: DnsGroupFilter) {
        self.profiles.remove(&group.0);
        self.filters.insert(group.0, filter);
    }
}

impl World {
    fn group_named(&self, group: GroupId) -> String {
        self.groups
            .iter()
            .find(|g| g.id == group)
            .map_or_else(|| "oficina".into(), |g| g.name.clone())
    }

    pub(super) fn dns_lists(&self) -> Vec<DnsList> {
        self.dns_lists.all(|group| self.group_named(group))
    }

    /// What each filtered group applies, for the overview.
    pub(super) fn dns_groups(&self) -> Vec<DnsGroupRow> {
        self.dns_lists
            .filters
            .iter()
            .map(|(group, filter)| DnsGroupRow {
                id: GroupId(*group),
                name: self.group_named(GroupId(*group)),
                filter: self.dns_lists.profiles.get(group).map_or_else(
                    || acequia_i18n::t!("count-lists", count = filter.lists.len()),
                    |name| (*name).to_owned(),
                ),
                allowed: if *group == 10 { 3 } else { 0 },
            })
            .collect()
    }

    pub(super) fn dns_group(&self, group: GroupId) -> DnsGroup {
        let filter = self
            .dns_lists
            .filters
            .get(&group.0)
            .cloned()
            .unwrap_or_default();
        DnsGroup {
            group: self.group_named(group),
            devices: 48,
            profile: self
                .dns_lists
                .profiles
                .get(&group.0)
                .map(|name| (*name).to_owned()),
            allowed: if group == GroupId(10) {
                ALLOWED.map(str::to_owned).to_vec()
            } else {
                Vec::new()
            },
            filter,
            lists: self.dns_lists(),
        }
    }
}

impl MockWorld<'_> {
    /// The lists, with the groups that apply each.
    #[must_use]
    pub fn dns_lists(&self) -> Vec<DnsList> {
        self.0.dns_lists()
    }

    /// No lists yet, and nothing filtered.
    pub fn dns_lists_empty(&mut self) {
        self.0.dns_lists = DnsLists {
            lists: Vec::new(),
            filters: BTreeMap::new(),
            profiles: BTreeMap::new(),
            next: 1,
        };
    }

    /// The list `name` could not be downloaded last time.
    pub fn dns_list_failing(&mut self, name: &str, problem: DnsListProblem) {
        for list in &mut self.0.dns_lists.lists {
            if list.spec.name == name {
                list.problem = Some(problem);
            }
        }
    }

    /// The id of the list `name`.
    #[must_use]
    pub fn dns_list_id(&self, name: &str) -> Option<DnsListId> {
        self.0
            .dns_lists
            .lists
            .iter()
            .find(|list| list.spec.name == name)
            .map(|list| list.id)
    }
}
