//! The organization's DNS block lists, over the control session.

use std::time::Duration;

use acequia_core::DnsListId;
use acequia_core::control::admin::{
    self as core, AdminCall, AdminReply, DNS_LIST_PART_SIZE, DnsGroupFilter, DnsListSource,
    DnsListSpec,
};

use super::super::convert::ago;
use super::{Admin, unexpected};
use crate::backend::types::{self as app, DnsGroup, DnsList, PickedText, Submitted};
use crate::backend::{BackendError, Pending};

/// A file travels in parts, and the coordinator takes so many calls a
/// second from a device: a part it puts off is sent again after this long.
const PART_PAUSE: Duration = Duration::from_millis(500);
/// Times in a row a part is put off before giving up.
const PART_WAITS: u32 = 60;

impl Admin {
    async fn lists(&self) -> Result<Vec<DnsList>, BackendError> {
        let AdminReply::DnsLists(lists) = self.call(AdminCall::DnsLists).await? else {
            return Err(unexpected());
        };
        Ok(self
            .names(None, |n| {
                lists
                    .iter()
                    .map(|view| DnsList {
                        id: view.id,
                        spec: view.list.clone(),
                        rules: view.rules,
                        changed: view.pinned_at.map(ago),
                        problem: view.problem,
                        groups: view
                            .groups
                            .iter()
                            .map(|group| (n.ids.group(*group), n.dir.group_name(*group)))
                            .collect(),
                    })
                    .collect()
            })
            .await)
    }

    /// Sends the content of an imported list, a part at a time.
    async fn upload(&self, file: &PickedText, blake3: [u8; 32]) -> Result<(), BackendError> {
        let size = u32::try_from(file.content.len()).unwrap_or(u32::MAX);
        let part_size = usize::try_from(DNS_LIST_PART_SIZE).unwrap_or(usize::MAX);
        for (index, part) in (0_u32..).zip(file.content.chunks(part_size)) {
            let mut waits = 0;
            loop {
                let call = AdminCall::DnsListUpload {
                    blake3,
                    size,
                    index,
                    data: part.to_vec(),
                };
                match self.client.admin_async(call).await {
                    Ok(AdminReply::Done) => break,
                    Ok(_) => return Err(unexpected()),
                    Err(error) if waits < PART_WAITS && put_off(&error) => {
                        waits += 1;
                        async_io::Timer::after(PART_PAUSE).await;
                    }
                    Err(error) => return Err(super::client_error(error)),
                }
            }
        }
        Ok(())
    }

    async fn submit_list(&self, change: core::Change) -> Result<Submitted, BackendError> {
        let me = self.me().await?;
        let submitted = self.submit_core(change, String::new()).await?;
        Ok(self.submitted(&me, &submitted).await)
    }
}

/// Whether the coordinator asks to send it again later.
const fn put_off(error: &acequia_ipc::ClientError) -> bool {
    matches!(
        error,
        acequia_ipc::ClientError::Service(acequia_ipc::IpcError::Admin(core::AdminError::Limited))
    )
}

pub(in super::super) fn dns_lists(admin: &Admin) -> Pending<Vec<DnsList>> {
    admin.run(async |a| {
        a.directory().await?;
        a.lists().await
    })
}

pub(in super::super) fn dns_group(admin: &Admin, group: app::GroupId) -> Pending<DnsGroup> {
    admin.run(async move |a| {
        a.directory().await?;
        let remote = a.remote_group(group)?;
        let AdminReply::DnsGroupFilter(view) =
            a.call(AdminCall::DnsGroupFilter { group: remote }).await?
        else {
            return Err(unexpected());
        };
        let AdminReply::DnsGroup(assigned) = a.call(AdminCall::DnsGroup { group: remote }).await?
        else {
            return Err(unexpected());
        };
        let profile = match assigned.profile {
            Some(id) => match a.call(AdminCall::DnsProfiles).await? {
                AdminReply::DnsProfiles(profiles) => profiles
                    .into_iter()
                    .find(|p| p.id == id)
                    .map(|p| p.profile.name),
                _ => None,
            },
            None => None,
        };
        let lists = a.lists().await?;
        let (group, devices) = a
            .names(None, |n| {
                (
                    n.dir.group_name(remote),
                    n.dir.group(remote).map_or(0, |g| g.devices),
                )
            })
            .await;
        Ok(DnsGroup {
            group,
            devices,
            profile,
            filter: view.filter,
            lists,
            allowed: view.allowed_domains,
        })
    })
}

pub(in super::super) fn save_dns_list(
    admin: &Admin,
    id: Option<DnsListId>,
    mut spec: DnsListSpec,
    file: Option<PickedText>,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        a.directory().await?;
        if let Some(file) = file {
            let blake3 = *blake3::hash(&file.content).as_bytes();
            a.upload(&file, blake3).await?;
            spec.source = DnsListSource::File {
                blake3,
                name: file.name,
            };
        }
        a.submit_list(match id {
            Some(id) => core::Change::DnsListUpdate { id, list: spec },
            None => core::Change::DnsListCreate(spec),
        })
        .await
    })
}

pub(in super::super) fn delete_dns_list(admin: &Admin, id: DnsListId) -> Pending<Submitted> {
    admin.run(async move |a| a.submit_list(core::Change::DnsListDelete { id }).await)
}

pub(in super::super) fn refresh_dns_list(admin: &Admin, id: DnsListId) -> Pending<()> {
    admin.run(async move |a| a.done(AdminCall::DnsListRefresh { id }).await)
}

pub(in super::super) fn set_dns_group(
    admin: &Admin,
    group: app::GroupId,
    filter: DnsGroupFilter,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let group = a.remote_group(group)?;
        a.submit_list(core::Change::DnsGroupLists { group, filter })
            .await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_busy_coordinator_puts_parts_off() {
        let refused =
            |error| acequia_ipc::ClientError::Service(acequia_ipc::IpcError::Admin(error));
        assert!(put_off(&refused(core::AdminError::Limited)));
        assert!(!put_off(&refused(core::AdminError::Forbidden)));
        assert!(!put_off(&acequia_ipc::ClientError::Service(
            acequia_ipc::IpcError::Offline
        )));
    }
}
