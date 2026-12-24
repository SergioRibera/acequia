//! The mock organization's DNS block lists.

use acequia_core::{BlocklistFormat, LocalId, OrgId};

use super::{MockWorld, World};
use crate::backend::BackendError;
use crate::backend::types::{
    Ago, DNS_LIST_PRESETS, DnsList, DnsListId, DnsListProblem, DnsListSource, DnsListSpec,
    PickedText,
};

/// The lists.
#[derive(Debug)]
pub(super) struct DnsLists {
    lists: Vec<DnsList>,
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
        used_by: Vec::new(),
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
            used_by: Vec::new(),
        });
        Self { lists, next: 5 }
    }
}

fn gone() -> BackendError {
    BackendError::Refused("esa lista ya no existe".into())
}

impl DnsLists {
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
                used_by: Vec::new(),
            });
            self.next += 1;
        }
        Ok(())
    }

    pub(super) fn delete(&mut self, list: DnsListId) -> Result<(), BackendError> {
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
}

impl World {
    /// The lists, with the rules that name each.
    pub(super) fn dns_lists(&self) -> Vec<DnsList> {
        self.dns_lists
            .lists
            .iter()
            .map(|list| DnsList {
                used_by: self.rules_of_list(list.id),
                ..list.clone()
            })
            .collect()
    }
}

impl MockWorld<'_> {
    /// The lists, with the rules that name each.
    #[must_use]
    pub fn dns_lists(&self) -> Vec<DnsList> {
        self.0.dns_lists()
    }

    /// No lists yet.
    pub fn dns_lists_empty(&mut self) {
        self.0.dns_lists = DnsLists {
            lists: Vec::new(),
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
