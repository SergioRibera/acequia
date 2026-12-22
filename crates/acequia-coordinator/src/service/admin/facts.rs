//! The coordinator-held analytics of a day (docs/analytics.md §3.5 to
//! §3.9): what the directory database already holds, rolled up into daily
//! rows of the analytics store. Snapshots of state (directory counts,
//! posture, the connection lock) describe the moment they are written, so
//! the last write of a day is the day's; rollups of what happened in a day
//! (invitations, registrations, requests, audit rows, API calls, webhook
//! deliveries, tokens, policy versions) can be written again for a closed
//! day with the same result.
//!
//! Nothing here reads a name, note, reason, address or secret: rows name
//! kinds, checks, routes, event types and ids (tokens and webhooks, which
//! are infrastructure, by id).

use std::collections::{BTreeSet, HashMap};

use acequia_core::control::admin::Dataset;
use acequia_core::{DeviceId, PostureCheck, UserId};

use crate::Coordinator;
use crate::analytics::metric::Values;
use crate::analytics::query::hex;
use crate::analytics::snapshot::SnapshotRow;
use crate::analytics::{ORG_TOTAL, owner_bytes};
use crate::error::Error;
use crate::model::Clock;
use crate::service::convert;

/// One row of the organization cell.
fn org_row(k1: &str, k2: &str, values: &[i64]) -> SnapshotRow {
    SnapshotRow {
        group: ORG_TOTAL,
        k1: k1.to_owned(),
        k2: k2.to_owned(),
        values: Values::of(values),
        buckets: BTreeSet::new(),
    }
}

/// What a policy version's subject says it changed: `rule`, `dns`,
/// `exit`, `share`, `role`, `member`, `token`, `webhook`, `analytics`,
/// `rules` (a whole text), `policy` (no subject).
fn version_kind(subject: Option<&str>) -> String {
    subject.map_or_else(
        || "policy".to_owned(),
        |subject| {
            let kind = subject.split(':').next().unwrap_or(subject);
            kind.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(32)
                .collect()
        },
    )
}

/// The status class of an HTTP status: values of `[calls, ok,
/// client_errors, server_errors]`.
fn status_values(status: i64, calls: i64) -> [i64; 4] {
    match status {
        400..=499 => [calls, 0, calls, 0],
        500..=599 => [calls, 0, 0, calls],
        _ => [calls, calls, 0, 0],
    }
}

/// Day `day` as `[from, to)`, Unix seconds.
const fn bounds(day: u32) -> (i64, i64) {
    let from = day as i64 * 86_400;
    (from, from + 86_400)
}

fn within(at: i64, (from, to): (i64, i64)) -> bool {
    at >= from && at < to
}

impl<C: Clock> Coordinator<C> {
    /// Writes the rollups of `day` and, when `now` is in it, the
    /// snapshots of state. Each dataset's day is replaced whole.
    ///
    /// # Errors
    ///
    /// [`Error::Store`], [`Error::Compile`].
    #[expect(
        clippy::too_many_lines,
        reason = "one read of the directory database, then one block per dataset"
    )]
    pub(crate) async fn snapshot_facts(&self, day: u32) -> Result<(), Error> {
        let Some(state) = self.analytics_state() else {
            return Ok(());
        };
        let org = self.org;
        let now = self.now().0;
        let range = bounds(day);
        let current = within(now, range);
        let settings = self.analytics_history().await?;
        let per_device = settings.per_device_at(now);
        let mut tx = self.store.read().await?;
        let invites = tx.invite_facts(org, range.0, range.1).await?;
        let devices = tx.device_facts(org).await?;
        let audit = tx.audit_facts(org, range.0, range.1).await?;
        let requests = tx.request_facts(org, range.0, range.1).await?;
        let calls = tx.api_call_facts(org, range.0, range.1).await?;
        let deliveries = tx.delivery_facts(org, range.0, range.1).await?;
        let tokens = tx.token_facts(org).await?;
        let versions = tx.version_facts(org, range.0, range.1).await?;
        let people = tx.person_facts(org).await?;
        let posture = tx.posture_facts(org).await?;
        let stale_after = tx.posture_stale_secs(org).await?;
        let roles = tx.role_members(org).await?;
        let lock = tx.stored_lock(org).await?;
        tx.commit().await?;
        let store = &state.store;
        let buckets = state.buckets.clone();

        // ENR-1: invitations by target kind.
        let mut rows = Vec::new();
        for invite in &invites {
            if within(invite.created_at, range) {
                rows.push(org_row(
                    invite.kind,
                    "",
                    &[
                        1,
                        0,
                        0,
                        i64::from(invite.groups),
                        i64::from(invite.approval),
                        i64::from(invite.by_token),
                    ],
                ));
            }
            if invite.revoked_at.is_some_and(|at| within(at, range)) {
                rows.push(org_row(invite.kind, "", &[0, 0, 1]));
            }
        }
        for device in &devices {
            if let Some(kind) = device.invite
                && within(device.created_at, range)
            {
                rows.push(org_row(kind, "", &[0, 1]));
            }
        }
        store
            .replace_day(org, day, Dataset::EnrollmentInvites, rows)
            .await?;

        // ENR-2: registrations by how, and approval decisions.
        let by_name: HashMap<&str, &crate::store::DeviceFact> = devices
            .iter()
            .map(|device| (device.name.as_str(), device))
            .collect();
        let enrolled: HashMap<&str, &str> = audit
            .iter()
            .filter(|row| row.action == "device.enroll")
            .filter_map(|row| {
                let mut words = row.subject.split(' ');
                let device = words.next()?;
                let how = if words.next()? == "open" {
                    "open"
                } else {
                    "provider"
                };
                Some((device, how))
            })
            .collect();
        let via = |device: &crate::store::DeviceFact| -> &'static str {
            match device.invite {
                Some(_) if device.approval_invite => "approval_invite",
                Some(_) => "invite",
                None => enrolled
                    .get(device.name.as_str())
                    .copied()
                    .unwrap_or("other"),
            }
        };
        let mut rows = Vec::new();
        for device in devices.iter().filter(|d| within(d.created_at, range)) {
            rows.push(org_row(via(device), "", &[1, i64::from(device.pending)]));
        }
        for row in &audit {
            let decided = match row.action.as_str() {
                "device.approve" => 2,
                "device.reject" => 3,
                _ => continue,
            };
            let Some(device) = by_name.get(row.subject.as_str()) else {
                continue;
            };
            let mut values = [0i64; 5];
            values[decided] = 1;
            if decided == 2 {
                values[4] = (row.at - device.created_at).max(0);
            }
            rows.push(org_row(via(device), "", &values));
        }
        store
            .replace_day(org, day, Dataset::EnrollmentRegistrations, rows)
            .await?;

        // ADM-1: change requests created and decided.
        let mut rows = Vec::new();
        for request in &requests {
            if within(request.created_at, range) {
                rows.push(org_row("created", "", &[1]));
            }
            if let Some(decided) = request.decided_at.filter(|at| within(*at, range)) {
                let outcome = match request.status.as_str() {
                    "approved" => "applied",
                    "rejected" => "rejected",
                    "withdrawn" => "withdrawn",
                    "expired" => "expired",
                    _ => continue,
                };
                rows.push(org_row(
                    outcome,
                    "",
                    &[1, 1, (decided - request.created_at).max(0)],
                ));
            }
        }
        store
            .replace_day(org, day, Dataset::AdminRequests, rows)
            .await?;

        // ADM-2: direct admin actions by action.
        let rows = audit
            .iter()
            .map(|row| org_row(&row.action, "", &[1]))
            .collect();
        store
            .replace_day(org, day, Dataset::AdminAudit, rows)
            .await?;

        // INT-1: API calls per token, route and status class.
        let rows = calls
            .iter()
            .map(|call| {
                org_row(
                    &hex(&call.token),
                    &call.route,
                    &status_values(call.status, call.calls),
                )
            })
            .collect();
        store.replace_day(org, day, Dataset::ApiUsage, rows).await?;

        // INT-2: webhook deliveries per webhook and event type.
        let rows = deliveries
            .iter()
            .map(|delivery| {
                let state = |name: &str| i64::from(delivery.state == name);
                org_row(
                    &hex(&delivery.webhook),
                    &delivery.event_type,
                    &[
                        state("succeeded"),
                        i64::from(delivery.attempt > 1),
                        state("failed"),
                        state("dropped"),
                        delivery.duration_ms,
                    ],
                )
            })
            .collect();
        store
            .replace_day(org, day, Dataset::WebhookDeliveries, rows)
            .await?;

        // INT-3: tokens created, claimed, revoked and expired.
        let mut rows = Vec::new();
        for token in &tokens {
            let mut count = |at: Option<i64>, kind: &str| {
                if at.is_some_and(|at| within(at, range)) {
                    rows.push(org_row(kind, "", &[1]));
                }
            };
            count(Some(token.created_at), "created");
            if token.never_expires {
                count(Some(token.created_at), "never_expiring");
            }
            count(token.claimed_at, "claimed");
            count(token.revoked_at, "revoked");
            count(token.expires_at.filter(|at| *at <= now), "expired");
        }
        store
            .replace_day(org, day, Dataset::ApiTokens, rows)
            .await?;

        // POL-4: policy versions by what they changed.
        let rows = versions
            .iter()
            .map(|version| {
                org_row(
                    &version_kind(version.subject.as_deref()),
                    "",
                    &[1, i64::from(version.approved), i64::from(version.by_token)],
                )
            })
            .collect();
        store
            .replace_day(org, day, Dataset::PolicyVersions, rows)
            .await?;

        if !current {
            return Ok(());
        }

        // Snapshots of state: the directory as it stands now.
        let (live, required) = self
            .on_snapshot(|snapshot| {
                let directory = &snapshot.directory;
                let live: Vec<(DeviceId, Option<UserId>, Vec<[u8; 16]>)> = directory
                    .devices()
                    .map(|device| {
                        let groups = directory
                            .groups_of(device)
                            .into_iter()
                            .filter(|group| group.org() == org)
                            .map(|group| *group.local().as_bytes())
                            .collect();
                        (device, directory.owner(device), groups)
                    })
                    .collect();
                (live, super::posture::required_by_device(snapshot, org))
            })
            .await?;
        let holders: BTreeSet<UserId> = roles.iter().map(|(_, user, _)| *user).collect();
        let person: HashMap<UserId, &crate::store::PersonFact> =
            people.iter().map(|person| (person.id, person)).collect();

        // ENR-4: devices and people per group.
        let mut rows = Vec::new();
        for (device, owner, groups) in &live {
            let bucket = buckets.bucket(&owner_bytes(*owner, *device));
            for group in std::iter::once(ORG_TOTAL).chain(groups.iter().copied()) {
                rows.push(SnapshotRow {
                    group,
                    values: Values::of(&[1]),
                    buckets: BTreeSet::from([bucket]),
                    ..SnapshotRow::default()
                });
            }
        }
        // People per group: distinct owners, counted once per cell; role
        // holders likewise (in the peak column).
        let mut owners_of: HashMap<[u8; 16], BTreeSet<UserId>> = HashMap::new();
        for (_, owner, groups) in &live {
            if let Some(owner) = owner {
                for group in std::iter::once(ORG_TOTAL).chain(groups.iter().copied()) {
                    owners_of.entry(group).or_default().insert(*owner);
                }
            }
        }
        for (group, owners) in &owners_of {
            let people_in = owners.len();
            let placeholders = owners
                .iter()
                .filter(|owner| person.get(owner).is_some_and(|p| p.placeholder))
                .count();
            let linked = owners
                .iter()
                .filter(|owner| person.get(owner).is_some_and(|p| p.linked))
                .count();
            let role_holders = owners
                .iter()
                .filter(|owner| holders.contains(owner))
                .count();
            let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
            rows.push(SnapshotRow {
                group: *group,
                values: Values {
                    peak: count(role_holders),
                    ..Values::of(&[
                        0,
                        0,
                        0,
                        count(people_in),
                        count(placeholders),
                        count(linked),
                    ])
                },
                ..SnapshotRow::default()
            });
        }
        let pending = devices
            .iter()
            .filter(|device| device.pending && device.revoked_at.is_none())
            .count();
        let revoked = devices
            .iter()
            .filter(|device| device.revoked_at.is_some())
            .count();
        rows.push(org_row(
            "",
            "",
            &[
                0,
                i64::try_from(pending).unwrap_or(i64::MAX),
                i64::try_from(revoked).unwrap_or(i64::MAX),
            ],
        ));
        store
            .replace_day(org, day, Dataset::DirectoryCounts, rows)
            .await?;

        // PST-1 and PST-2: each required check per device.
        let reports: HashMap<[u8; 16], (Vec<PostureCheck>, i64)> = posture
            .iter()
            .map(|(device, class, received)| (*device, (convert::parse_class(class), *received)))
            .collect();
        let mut rows = Vec::new();
        let mut device_rows = Vec::new();
        for (device, owner, groups) in &live {
            let Some(checks) = required.get(device) else {
                continue;
            };
            let local = *device.local().as_bytes();
            let bucket = buckets.bucket(&owner_bytes(*owner, *device));
            let report = reports.get(&local);
            for check in checks {
                let name = check.to_string();
                let state = match report {
                    None => 2,
                    Some((_, received)) if now - received > stale_after => 3,
                    Some((satisfied, _)) if super::posture::meets(satisfied, *check) => 0,
                    Some(_) => 1,
                };
                let mut values = [0i64; 5];
                values[state] = 1;
                values[4] = 1;
                for group in std::iter::once(ORG_TOTAL).chain(groups.iter().copied()) {
                    rows.push(SnapshotRow {
                        group,
                        k1: name.clone(),
                        values: Values::of(&values),
                        buckets: BTreeSet::from([bucket]),
                        ..SnapshotRow::default()
                    });
                }
                if per_device {
                    let age = report.map_or(-1, |(_, received)| (now - received).max(0) / 3_600);
                    device_rows.push(SnapshotRow {
                        group: local,
                        k1: name,
                        values: Values::of(&[i64::from(state == 0), age]),
                        ..SnapshotRow::default()
                    });
                }
            }
        }
        store
            .replace_day(org, day, Dataset::PostureCompliance, rows)
            .await?;
        if per_device {
            store
                .replace_day(org, day, Dataset::PostureDevice, device_rows)
                .await?;
        }

        // LCK-1: devices the connection lock holds and exempts.
        let mut rows = Vec::new();
        if lock.enabled {
            let exempt_roles: BTreeSet<UserId> = roles
                .iter()
                .filter(|(role, _, _)| lock.exempt_roles.contains(role))
                .map(|(_, user, _)| *user)
                .collect();
            for (device, owner, _) in &live {
                let kind = match owner {
                    Some(owner) if lock.exempt_users.contains(owner) => "exempt_name",
                    Some(owner) if exempt_roles.contains(owner) => "exempt_role",
                    _ => "locked",
                };
                rows.push(SnapshotRow {
                    group: ORG_TOTAL,
                    k1: kind.to_owned(),
                    values: Values::of(&[1]),
                    buckets: BTreeSet::from([buckets.bucket(&owner_bytes(*owner, *device))]),
                    ..SnapshotRow::default()
                });
            }
        }
        store
            .replace_day(org, day, Dataset::LockCoverage, rows)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_kinds_come_from_the_subject() {
        assert_eq!(version_kind(None), "policy");
        assert_eq!(version_kind(Some("rule:ab12")), "rule");
        assert_eq!(version_kind(Some("rules:*")), "rules");
        assert_eq!(version_kind(Some("analytics")), "analytics");
        assert_eq!(status_values(201, 3), [3, 3, 0, 0]);
        assert_eq!(status_values(404, 2), [2, 0, 2, 0]);
        assert_eq!(status_values(503, 1), [1, 0, 0, 1]);
    }
}
