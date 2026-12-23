//! `device revoke-bulk`: revoking many devices during an incident.

use std::time::Duration;

use acequia_coordinator::model::{Clock as _, SystemClock, Timestamp};
use acequia_coordinator::{DeviceSelection, SelectedDevice};
use clap::Args;

use super::confirm::confirm;
use super::{Admin, CliError, invite_id};

/// An instant as typed: RFC 3339, a date, or how long ago.
#[derive(Clone, Copy, Debug)]
pub(super) enum When {
    At(Timestamp),
    Ago(Duration),
}

impl When {
    fn resolve(self, now: Timestamp) -> Timestamp {
        match self {
            Self::At(at) => at,
            Self::Ago(ago) => Timestamp(
                now.0
                    .saturating_sub(i64::try_from(ago.as_secs()).unwrap_or(i64::MAX)),
            ),
        }
    }
}

impl std::str::FromStr for When {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(at) = text.parse::<Timestamp>() {
            return Ok(Self::At(at));
        }
        let ago = text
            .char_indices()
            .next_back()
            .and_then(|(split, unit)| {
                let count: u32 = text[..split].parse().ok()?;
                let count = u64::from(count);
                match unit {
                    'm' => Some(Duration::from_mins(count)),
                    'h' => Some(Duration::from_hours(count)),
                    'd' => Some(Duration::from_hours(count * 24)),
                    _ => None,
                }
            })
            .map(Self::Ago);
        ago.ok_or_else(|| {
            "expected 2026-12-01, 2026-12-01T09:30:00Z (UTC), or how long ago: 90m, 12h, 7d"
                .to_owned()
        })
    }
}

/// Which devices: those matching every option given.
#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches of a command line"
)]
pub(super) struct BulkRevoke {
    /// Registered since this instant (UTC), or this long ago (`90m`, `12h`, `7d`).
    #[arg(long, value_name = "WHEN")]
    since: Option<When>,
    /// Registered before this instant (UTC), or this long ago.
    #[arg(long, value_name = "WHEN")]
    until: Option<When>,
    /// Registered with this invite (id, as `invite list` shows it).
    #[arg(long, value_name = "INVITE", conflicts_with = "no_invite")]
    invite: Option<String>,
    /// Registered without an invite: provider sign-in or open enrollment.
    #[arg(long)]
    no_invite: bool,
    /// Owned by this user (name or id).
    #[arg(long, value_name = "USER")]
    owner: Option<String>,
    /// In this group, directly, through their owner or a nested group.
    #[arg(long, value_name = "GROUP")]
    group: Option<String>,
    /// Never approved: still waiting for approval.
    #[arg(long)]
    pending: bool,
    /// Owned by a placeholder: an account nobody signed in to.
    #[arg(long)]
    placeholders: bool,
    /// Also revoke the devices of the last owner, which are left alone
    /// otherwise.
    #[arg(long)]
    include_last_owner: bool,
    /// Revoke without asking. Without it nothing changes unless `yes` is
    /// typed on a terminal.
    #[arg(long)]
    yes: bool,
}

impl BulkRevoke {
    /// The options as the audit log keeps them: what was asked, by id.
    fn describe(&self, selection: &DeviceSelection) -> String {
        let mut words = Vec::new();
        if let Some(at) = selection.since {
            words.push(format!("since={at}"));
        }
        if let Some(at) = selection.until {
            words.push(format!("until={at}"));
        }
        if let Some(invite) = selection.invite {
            words.push(format!("invite={}", invite.local()));
        }
        if let Some(owner) = selection.owner {
            words.push(format!("owner={}", owner.local()));
        }
        if let Some(group) = selection.group {
            words.push(format!("group={}", group.local()));
        }
        for (given, word) in [
            (selection.without_invite, "no-invite"),
            (selection.pending, "pending"),
            (selection.placeholders, "placeholders"),
            (self.include_last_owner, "include-last-owner"),
        ] {
            if given {
                words.push(word.to_owned());
            }
        }
        words.join(" ")
    }

    pub(super) async fn run(self, admin: &Admin) -> Result<(), CliError> {
        let now = SystemClock.now();
        let selection = DeviceSelection {
            since: self.since.map(|when| when.resolve(now)),
            until: self.until.map(|when| when.resolve(now)),
            invite: self
                .invite
                .as_deref()
                .map(|invite| invite_id(admin, invite))
                .transpose()?,
            without_invite: self.no_invite,
            owner: match &self.owner {
                Some(owner) => Some(admin.user(owner).await?.id),
                None => None,
            },
            group: match &self.group {
                Some(group) => Some(admin.group(group).await?.id),
                None => None,
            },
            pending: self.pending,
            placeholders: self.placeholders,
        };
        let mut plan = admin.plan_revocation(&selection).await?;
        if self.include_last_owner {
            plan.revoke.append(&mut plan.held);
        }
        if !plan.held.is_empty() {
            println!(
                "left alone, no owner would keep a device (--include-last-owner revokes them too):"
            );
            table(&plan.held);
        }
        if plan.revoke.is_empty() {
            println!("no devices to revoke");
            return Ok(());
        }
        println!("to revoke:");
        table(&plan.revoke);
        confirm(self.yes, &format!("revoke {} device(s)", plan.revoke.len()))?;
        let done = admin
            .revoke_devices(
                &plan.ids(),
                &self.describe(&selection),
                self.include_last_owner,
            )
            .await?;
        println!("revoked {} device(s)", done.revoked.len());
        for device in &done.skipped {
            println!("skipped {device}: it changed since the list above");
        }
        let invites: std::collections::BTreeSet<_> = plan
            .revoke
            .iter()
            .filter_map(|found| found.device.invite)
            .collect();
        if !invites.is_empty() {
            eprintln!("the invites they used stay as they were (`invite revoke <id>`):");
            for invite in invites {
                eprintln!("  {}", invite.local());
            }
        }
        Ok(())
    }
}

fn table(devices: &[SelectedDevice]) {
    println!(
        "  {:<20}  {:<20}  {:<20}  {:<16}  ID",
        "NAME", "OWNER", "REGISTERED", "STATE"
    );
    for SelectedDevice { device, owner_name } in devices {
        println!(
            "  {:<20}  {:<20}  {:<20}  {:<16}  {}",
            device.name.as_str(),
            owner_name,
            device.created_at.to_string(),
            if device.pending {
                "waiting"
            } else if device.suspended {
                "suspended"
            } else if device.expired {
                "expired"
            } else {
                "active"
            },
            device.id
        );
    }
}
