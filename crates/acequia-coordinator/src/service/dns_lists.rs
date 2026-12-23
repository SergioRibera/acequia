//! The organization's DNS block lists: what administrators see and edit,
//! the copy of each list nodes fall back to, and what nodes are told about
//! the lists they apply.

use std::collections::BTreeSet;

use acequia_core::control::admin::{
    AdminError, AdminReply, Change, DNS_GROUP_LISTS_MAX, DNS_LIST_FILE_MAX, DNS_LIST_NAME_MAX,
    DNS_LIST_PART_SIZE, DNS_LIST_URL_MAX, DNS_LISTS_MAX, DnsGroupFilter, DnsGroupFilterView,
    DnsListPart, DnsListSource, DnsListSpec, DnsListView, Field, NOTE_MAX, dns_list_name,
};
use acequia_core::control::{DnsListNote, DnsLists};
use acequia_core::{BlocklistFormat, DeviceId, DnsListId, GroupId};
use acequia_dns::Blocklist;

use super::Coordinator;
use super::admin::{Effect, Prepared, bounded, invalid};
use crate::error::Error;
use crate::model::{BlocklistPin, Clock, Timestamp};
use crate::store::{DnsListRow, Tx};

/// Uploads no list uses yet an organization may hold.
const UNUSED_UPLOADS_MAX: u32 = 16;
/// How long a superseded download is kept, for nodes that have not heard of
/// the new one.
const DOWNLOAD_KEPT_SECS: i64 = 24 * 60 * 60;
/// How long an imported file no list uses is kept, so deleting a list or
/// replacing its file can be undone.
const UPLOAD_KEPT_SECS: i64 = 30 * 24 * 60 * 60;

/// Reads a list off the async threads: how many names it blocks, 0 when it
/// cannot be read as `format`.
pub(super) async fn count_rules(format: BlocklistFormat, content: Vec<u8>) -> u64 {
    // A panic while parsing counts as an unusable list.
    tokio::task::spawn_blocking(move || Blocklist::parse(format, &content))
        .await
        .map_or(0, |list| list.block_rules() as u64)
}

fn spec_of(row: &DnsListRow) -> DnsListSpec {
    DnsListSpec {
        name: shown_name(row),
        reason: row.reason.clone(),
        source: match (&row.file_name, row.pin) {
            (Some(name), Some(pin)) => DnsListSource::File {
                blake3: pin.blake3,
                name: name.clone(),
            },
            _ => DnsListSource::Url(row.url.clone()),
        },
        format: row.format,
        notify: row.notify,
        requests: row.requests,
    }
}

fn shown_name(row: &DnsListRow) -> String {
    if row.name == row.url {
        dns_list_name(&row.url)
    } else {
        row.name.clone()
    }
}

/// What a list tells the people it blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ListWords {
    name: String,
    reason: String,
    notify: bool,
    requests: bool,
}

impl ListWords {
    pub(super) fn of(row: &DnsListRow) -> Self {
        Self {
            name: shown_name(row),
            reason: row.reason.clone(),
            notify: row.notify,
            requests: row.requests,
        }
    }

    pub(super) fn note(&self, blake3: [u8; 32]) -> DnsListNote {
        DnsListNote {
            blake3,
            name: self.name.clone(),
            reason: self.reason.clone(),
            notify: self.notify,
            requests: self.requests,
        }
    }
}

fn url_ok(url: &str) -> bool {
    url.len() <= DNS_LIST_URL_MAX
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
        && ["https://", "http://"].iter().any(|scheme| {
            url.strip_prefix(scheme)
                .is_some_and(|rest| !rest.is_empty())
        })
}

impl<C: Clock> Coordinator<C> {
    pub(super) async fn dns_list_views(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let lists = tx.dns_lists(self.org).await?;
        let assigned = tx.group_blocklists(self.org).await?;
        tx.commit().await?;
        let mut views: Vec<DnsListView> = lists
            .into_iter()
            .map(|row| DnsListView {
                id: row.id,
                list: spec_of(&row),
                rules: row.rules,
                pinned_at: row.pin.map(|pin| pin.pinned_at.0),
                checked_at: row.checked_at.map(|at| at.0),
                problem: row.problem,
                groups: assigned
                    .iter()
                    .filter(|assignment| assignment.url == row.url)
                    .map(|assignment| assignment.group)
                    .collect(),
            })
            .collect();
        views.sort_by_cached_key(|view| view.list.name.to_lowercase());
        Ok(AdminReply::DnsLists(views))
    }

    pub(super) async fn dns_group_filter_view(
        &self,
        group: GroupId,
    ) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        self.load_group(&mut tx, group).await?;
        let filter = self.group_filter(&mut tx, group).await?;
        let allowed_domains = tx
            .allowed_domains(self.org, Some(group))
            .await?
            .remove(&group)
            .map(|domains| domains.into_iter().collect())
            .unwrap_or_default();
        tx.commit().await?;
        Ok(AdminReply::DnsGroupFilter(DnsGroupFilterView {
            group,
            filter,
            allowed_domains,
        }))
    }

    async fn group_filter(&self, tx: &mut Tx, group: GroupId) -> Result<DnsGroupFilter, Error> {
        let assigned: BTreeSet<String> = tx
            .group_blocklists(self.org)
            .await?
            .into_iter()
            .filter(|assignment| assignment.group == group)
            .map(|assignment| assignment.url)
            .collect();
        Ok(DnsGroupFilter {
            lists: tx
                .dns_lists(self.org)
                .await?
                .into_iter()
                .filter(|list| assigned.contains(&list.url))
                .map(|list| list.id)
                .collect(),
            block_doh: tx.doh_blocked(self.org).await?.contains(&group),
        })
    }

    /// What undoes replacing a group's filter: its lists as they are.
    pub(super) async fn restore_group_filter(
        &self,
        tx: &mut Tx,
        group: GroupId,
    ) -> Result<Change, Error> {
        Ok(Change::DnsGroupLists {
            group,
            filter: self.group_filter(tx, group).await?,
        })
    }

    /// Prepares a change of the lists or of what a group applies.
    pub(super) async fn prepare_dns_list(
        &self,
        tx: &mut Tx,
        change: Change,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let lists = tx.dns_lists(self.org).await?;
        match change {
            Change::DnsListCreate(spec) => {
                let id = DnsListId::random(self.org).map_err(Error::Randomness)?;
                self.prepare_list_edit(tx, id, spec, &lists, version).await
            }
            Change::DnsListUpdate { id, list } => {
                if id.org() != self.org {
                    return Err(AdminError::NotFound);
                }
                self.prepare_list_edit(tx, id, list, &lists, version).await
            }
            Change::DnsListDelete { id } => {
                let old = lists
                    .iter()
                    .find(|list| list.id == id)
                    .ok_or(AdminError::NotFound)?;
                if tx
                    .group_blocklists(self.org)
                    .await?
                    .iter()
                    .any(|assignment| assignment.url == old.url)
                {
                    return Err(invalid(
                        Field::Request,
                        "take the list away from the groups that use it first",
                    ));
                }
                let spec = spec_of(old);
                let mut prepared = Prepared::new(
                    Change::DnsListDelete { id },
                    subject(id),
                    format!("Deleted the block list {}.", spec.name),
                    Effect::DnsListDelete(id),
                    version,
                );
                prepared.set_inverse(Change::DnsListUpdate { id, list: spec });
                Ok(prepared)
            }
            Change::DnsGroupLists { group, filter } => {
                self.prepare_group_lists(tx, group, filter, &lists, version)
                    .await
            }
            _ => Err(AdminError::Internal),
        }
    }

    async fn prepare_group_lists(
        &self,
        tx: &mut Tx,
        group: GroupId,
        filter: DnsGroupFilter,
        lists: &[DnsListRow],
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let found = self.load_group(tx, group).await?;
        let wanted: BTreeSet<DnsListId> = filter.lists.iter().copied().collect();
        if wanted.len() > DNS_GROUP_LISTS_MAX {
            return Err(invalid(Field::Request, "too many lists"));
        }
        let chosen: Vec<DnsListRow> = lists
            .iter()
            .filter(|list| wanted.contains(&list.id))
            .cloned()
            .collect();
        if chosen.len() != wanted.len() {
            return Err(AdminError::NotFound);
        }
        let previous = self.group_filter(tx, group).await?;
        let filter = DnsGroupFilter {
            lists: chosen.iter().map(|list| list.id).collect(),
            block_doh: filter.block_doh,
        };
        if previous == filter {
            return Err(AdminError::NoChange);
        }
        let mut summary = if chosen.is_empty() {
            format!("Set {} to use no block list", found.name)
        } else {
            let names: Vec<String> = chosen.iter().map(shown_name).collect();
            format!(
                "Set the block lists of {} to {}",
                found.name,
                names.join(", ")
            )
        };
        if previous.block_doh != filter.block_doh {
            summary.push_str(if filter.block_doh {
                " and blocked public encrypted DNS"
            } else {
                " and allowed public encrypted DNS"
            });
        }
        summary.push('.');
        let mut prepared = Prepared::new(
            Change::DnsGroupLists {
                group,
                filter: filter.clone(),
            },
            format!("dns:{}", group.local()),
            summary,
            Effect::DnsGroupLists {
                group,
                lists: chosen,
                block_doh: filter.block_doh,
            },
            version,
        );
        prepared.set_inverse(match tx.group_dns_profile(group).await? {
            profile @ Some(_) => Change::DnsProfileAssign { group, profile },
            None => Change::DnsGroupLists {
                group,
                filter: previous,
            },
        });
        Ok(prepared)
    }

    /// A list created, or edited when there is one with `id`.
    async fn prepare_list_edit(
        &self,
        tx: &mut Tx,
        id: DnsListId,
        spec: DnsListSpec,
        lists: &[DnsListRow],
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let name = spec.name.trim().to_owned();
        if name.is_empty() {
            return Err(invalid(Field::Name, "the list needs a name"));
        }
        bounded(&name, DNS_LIST_NAME_MAX, Field::Name, false)?;
        let reason = spec.reason.trim().to_owned();
        bounded(&reason, NOTE_MAX, Field::Description, true)?;
        let old = lists.iter().find(|list| list.id == id);
        if old.is_none() && lists.len() >= DNS_LISTS_MAX {
            return Err(invalid(Field::Request, "too many lists"));
        }
        if lists
            .iter()
            .any(|list| list.id != id && shown_name(list).to_lowercase() == name.to_lowercase())
        {
            return Err(AdminError::NameTaken);
        }
        let now = self.now();
        let mut row = DnsListRow {
            id,
            name,
            reason,
            url: String::new(),
            file_name: None,
            format: spec.format,
            notify: spec.notify,
            requests: spec.requests,
            created_at: old.map_or(now, |old| old.created_at),
            pin: None,
            checked_at: None,
            rules: None,
            problem: None,
        };
        match &spec.source {
            DnsListSource::Url(url) => {
                let url = url.trim();
                if !url_ok(url) {
                    return Err(invalid(Field::Url, "lists are http(s) URLs"));
                }
                if lists.iter().any(|list| list.id != id && list.url == url) {
                    return Err(invalid(Field::Url, "another list downloads from this URL"));
                }
                url.clone_into(&mut row.url);
                // The same source keeps its content; a new one is
                // downloaded, and what was approved stays until then.
                if let Some(old) = old.filter(|old| old.url == url && old.format == row.format) {
                    row.pin = old.pin;
                    row.checked_at = old.checked_at;
                    row.rules = old.rules;
                    row.problem = old.problem;
                }
            }
            DnsListSource::File { blake3, name } => {
                bounded(name, 255, Field::Request, false)?;
                let rules = self.imported_rules(tx, blake3, row.format, old).await?;
                row.url = DnsListRow::file_url(id);
                row.file_name = Some(name.clone());
                row.rules = Some(rules);
                row.checked_at = Some(now);
                row.pin = Some(
                    old.and_then(|old| old.pin)
                        .filter(|pin| pin.blake3 == *blake3)
                        .unwrap_or(BlocklistPin {
                            blake3: *blake3,
                            pinned_at: now,
                        }),
                );
            }
        }
        let after = spec_of(&row);
        if old.is_some_and(|old| spec_of(old) == after && old.name == row.name) {
            return Err(AdminError::NoChange);
        }
        let (summary, inverse) = match old {
            Some(old) => (
                format!("Edited the block list {}.", row.name),
                Change::DnsListUpdate {
                    id,
                    list: spec_of(old),
                },
            ),
            None => (
                format!("Added the block list {}.", row.name),
                Change::DnsListDelete { id },
            ),
        };
        let mut prepared = Prepared::new(
            Change::DnsListUpdate { id, list: after },
            subject(id),
            summary,
            Effect::DnsList {
                before: old.map(|old| old.url.clone()),
                list: Box::new(row),
            },
            version,
        );
        prepared.set_inverse(inverse);
        Ok(prepared)
    }

    /// Names an uploaded file blocks when read as `format`.
    async fn imported_rules(
        &self,
        tx: &mut Tx,
        blake3: &[u8; 32],
        format: BlocklistFormat,
        old: Option<&DnsListRow>,
    ) -> Result<u64, AdminError> {
        let known = old
            .filter(|old| old.format == format && old.pin.is_some_and(|pin| pin.blake3 == *blake3));
        if let Some(rules) = known.and_then(|old| old.rules) {
            return Ok(rules);
        }
        let content = self
            .read_content(tx, blake3)
            .await?
            .ok_or_else(|| invalid(Field::Request, "import the file again"))?;
        match count_rules(format, content).await {
            0 => Err(invalid(
                Field::Request,
                "the file has no name to block in this format",
            )),
            rules => Ok(rules),
        }
    }

    /// A complete content.
    async fn read_content(&self, tx: &mut Tx, blake3: &[u8; 32]) -> Result<Option<Vec<u8>>, Error> {
        let Some(row) = tx.list_content(self.org, blake3).await? else {
            return Ok(None);
        };
        let mut content = Vec::with_capacity(row.size as usize);
        for part in 0..row.parts {
            let Some(data) = tx.list_part(self.org, blake3, part).await? else {
                return Ok(None);
            };
            content.extend_from_slice(&data);
        }
        Ok((*blake3::hash(&content).as_bytes() == *blake3).then_some(content))
    }

    /// Writes a list and makes its groups follow it.
    pub(super) async fn write_dns_list(
        &self,
        tx: &mut Tx,
        before: Option<&str>,
        list: &DnsListRow,
    ) -> Result<(), Error> {
        tx.upsert_dns_list(list).await?;
        if let Some(before) = before {
            tx.follow_dns_list(before, list).await?;
        }
        Ok(())
    }

    /// Replaces what a group filters with.
    pub(super) async fn write_group_lists(
        &self,
        tx: &mut Tx,
        group: GroupId,
        lists: &[DnsListRow],
        block_doh: bool,
    ) -> Result<(), Error> {
        tx.set_group_dns_profile(group, None).await?;
        for assignment in tx.group_blocklists(self.org).await? {
            if assignment.group == group && !lists.iter().any(|list| list.url == assignment.url) {
                tx.delete_group_blocklist(group, &assignment.url).await?;
            }
        }
        for list in lists {
            tx.upsert_group_blocklist(group, &list.url, list.format)
                .await?;
            if let Some(pin) = &list.pin {
                tx.pin_group_blocklist(group, &list.url, &pin.blake3, pin.pinned_at)
                    .await?;
            }
        }
        tx.set_doh_blocked(group, block_doh).await?;
        Ok(())
    }

    /// Stores one part of a file to import; the last one to arrive checks
    /// the whole.
    pub(super) async fn upload_dns_list(
        &self,
        blake3: [u8; 32],
        size: u32,
        index: u32,
        data: &[u8],
    ) -> Result<AdminReply, AdminError> {
        if size == 0 || size > DNS_LIST_FILE_MAX {
            return Err(invalid(Field::Request, "the file is empty or too large"));
        }
        let parts = size.div_ceil(DNS_LIST_PART_SIZE);
        let expected = if index + 1 == parts {
            size - index * DNS_LIST_PART_SIZE
        } else {
            DNS_LIST_PART_SIZE
        };
        if index >= parts || data.len() != expected as usize {
            return Err(invalid(Field::Request, "this is not a part of the file"));
        }
        let mut tx = self.store.write().await?;
        match tx.list_content(self.org, &blake3).await? {
            Some(held) if held.size != size => {
                return Err(invalid(Field::Request, "the file's size does not match"));
            }
            Some(held) if held.rules.is_some() => return Ok(AdminReply::Done),
            Some(_) => {}
            None => {
                if tx.unused_uploads(self.org).await? >= UNUSED_UPLOADS_MAX {
                    return Err(AdminError::Limited);
                }
            }
        }
        tx.open_list_content(self.org, &blake3, size, true, self.now())
            .await?;
        tx.put_list_part(self.org, &blake3, index, data).await?;
        if tx.list_parts(self.org, &blake3).await? == parts {
            if self.read_content(&mut tx, &blake3).await?.is_none() {
                tx.drop_list_content(self.org, &blake3).await?;
                tx.commit().await?;
                return Err(invalid(
                    Field::Request,
                    "the file changed while it was sent; import it again",
                ));
            }
            // Its format is only known with the list that names it.
            tx.finish_list_content(self.org, &blake3, 0).await?;
        }
        tx.commit().await?;
        Ok(AdminReply::Done)
    }

    /// Keeps a copy of a downloaded list for the nodes that cannot get the
    /// same bytes.
    pub(super) async fn keep_download(
        &self,
        tx: &mut Tx,
        blake3: &[u8; 32],
        content: &[u8],
        rules: u64,
    ) -> Result<(), Error> {
        let held = tx.list_content(self.org, blake3).await?;
        if held.is_some_and(|held| held.rules.is_some()) {
            return Ok(());
        }
        let Ok(size) = u32::try_from(content.len()) else {
            return Ok(());
        };
        tx.open_list_content(self.org, blake3, size, false, self.now())
            .await?;
        for (index, part) in (0..).zip(content.chunks(DNS_LIST_PART_SIZE as usize)) {
            tx.put_list_part(self.org, blake3, index, part).await?;
        }
        tx.finish_list_content(self.org, blake3, rules).await?;
        Ok(())
    }

    /// Drops contents no list has used for a while.
    pub(super) async fn prune_contents(&self) -> Result<(), Error> {
        let now = self.now();
        let before = |secs: i64| Timestamp(now.0.saturating_sub(secs));
        let mut tx = self.store.write().await?;
        tx.prune_list_contents(
            self.org,
            now,
            before(DOWNLOAD_KEPT_SECS),
            before(UPLOAD_KEPT_SECS),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Part of a list `device` applies.
    pub(super) async fn dns_list_part(
        &self,
        device: DeviceId,
        blake3: [u8; 32],
        index: u32,
    ) -> Result<AdminReply, AdminError> {
        let applies = self
            .on_snapshot(move |snapshot| snapshot.applies_list(device, &blake3))
            .await?;
        if !applies {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.read().await?;
        let content = tx
            .list_content(self.org, &blake3)
            .await?
            .filter(|content| content.rules.is_some())
            .ok_or(AdminError::NotFound)?;
        let data = tx
            .list_part(self.org, &blake3, index)
            .await?
            .ok_or(AdminError::NotFound)?;
        tx.commit().await?;
        Ok(AdminReply::DnsListPart(DnsListPart {
            count: content.parts,
            data,
        }))
    }

    /// Has the refresh loop download `id` again now.
    pub(super) async fn refresh_dns_list(&self, id: DnsListId) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.write().await?;
        let list = tx
            .dns_lists(self.org)
            .await?
            .into_iter()
            .find(|list| list.id == id)
            .ok_or(AdminError::NotFound)?;
        if list.file_name.is_some() {
            return Err(invalid(Field::Request, "the list comes from a file"));
        }
        tx.expire_dns_list(id).await?;
        tx.commit().await?;
        self.lists_due.notify_one();
        Ok(AdminReply::Done)
    }

    /// Resolves when a list waits for its download.
    pub async fn blocklists_due(&self) {
        self.lists_due.notified().await;
    }

    /// The lists `node` applies in words.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn dns_list_notes(&self, node: DeviceId) -> Result<DnsLists, Error> {
        self.on_snapshot(move |snapshot| snapshot.list_notes(node))
            .await
    }

    /// A list for each source of `group`'s assignments without one.
    pub(super) async fn ensure_list(
        &self,
        tx: &mut Tx,
        url: &str,
        format: BlocklistFormat,
    ) -> Result<(), Error> {
        let id = DnsListId::random(self.org).map_err(Error::Randomness)?;
        tx.ensure_dns_list(id, url, format, self.now()).await?;
        Ok(())
    }
}

fn subject(id: DnsListId) -> String {
    format!("dnslist:{}", id.local())
}
