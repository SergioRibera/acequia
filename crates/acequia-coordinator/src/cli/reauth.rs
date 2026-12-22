//! `acequia-coordinator reauth`: how long a device may go without its
//! person proving it is theirs. Applied as the server operator, without
//! approval; the way back in when nobody else can change it.

use std::collections::BTreeSet;

use acequia_coordinator::Coordinator;
use acequia_coordinator::model::{SystemClock, Timestamp};
use acequia_core::control::admin::{ReauthenticationSpec, WithoutProvider};
use clap::{Args, Subcommand, ValueEnum};

use super::{CliError, output};

/// Devices of people without a sign-in provider.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum WithoutProviderArg {
    /// They never expire.
    Exempt,
    /// They expire and an admin renews them.
    Admin,
}

#[derive(Debug, Subcommand)]
pub(super) enum ReauthCommand {
    /// Show the setting and the devices it warns or expired.
    Show,
    /// Turn it on or change it; what is not given stays as it is.
    Set(SetArgs),
    /// Turn it off: expired devices return.
    Off,
}

#[derive(Debug, Args)]
pub(super) struct SetArgs {
    /// Days a device may go without its person signing in again.
    #[arg(long)]
    days: Option<u16>,
    /// Days before that in which its person is told.
    #[arg(long)]
    warning_days: Option<u16>,
    /// Devices of guests and people without a sign-in provider.
    #[arg(long)]
    without_provider: Option<WithoutProviderArg>,
    /// A group whose devices never expire, by name or id (repeat it;
    /// replaces the list).
    #[arg(long = "exempt-group", value_name = "GROUP")]
    exempt_groups: Vec<String>,
    /// A device that never expires, by name or id (repeat it; replaces the
    /// list).
    #[arg(long = "exempt-device", value_name = "DEVICE")]
    exempt_devices: Vec<String>,
    /// Exempt no group and no device.
    #[arg(long, conflicts_with_all = ["exempt_groups", "exempt_devices"])]
    clear_exemptions: bool,
}

impl ReauthCommand {
    pub(super) async fn run(self, admin: &Coordinator<SystemClock>) -> Result<(), CliError> {
        let current = admin.reauthentication().await?.spec;
        match self {
            Self::Show => {}
            Self::Off => {
                admin
                    .set_reauthentication(&ReauthenticationSpec {
                        period_days: 0,
                        ..current
                    })
                    .await?;
            }
            Self::Set(args) => {
                let spec = args.apply(admin, current).await?;
                admin.set_reauthentication(&spec).await?;
            }
        }
        show(admin).await
    }
}

impl SetArgs {
    async fn apply(
        self,
        admin: &Coordinator<SystemClock>,
        mut spec: ReauthenticationSpec,
    ) -> Result<ReauthenticationSpec, CliError> {
        if let Some(days) = self.days {
            spec.period_days = days;
        }
        if let Some(days) = self.warning_days {
            spec.warning_days = days;
        }
        if let Some(without) = self.without_provider {
            spec.without_provider = match without {
                WithoutProviderArg::Exempt => WithoutProvider::Exempt,
                WithoutProviderArg::Admin => WithoutProvider::AdminRenews,
            };
        }
        if self.clear_exemptions {
            spec.exempt_groups.clear();
            spec.exempt_devices.clear();
        }
        if !self.exempt_groups.is_empty() {
            spec.exempt_groups.clear();
            for group in &self.exempt_groups {
                spec.exempt_groups.push(admin.group(group).await?.id);
            }
        }
        if !self.exempt_devices.is_empty() {
            spec.exempt_devices.clear();
            for device in &self.exempt_devices {
                spec.exempt_devices.push(admin.device(device).await?.id);
            }
        }
        Ok(spec)
    }
}

async fn show(admin: &Coordinator<SystemClock>) -> Result<(), CliError> {
    let view = admin.reauthentication().await?;
    if !view.spec.enabled() {
        println!("re-authentication is off");
        return Ok(());
    }
    let names = output::Names::load(admin).await?;
    println!("period            {} days", view.spec.period_days);
    println!("warning           {} days before", view.spec.warning_days);
    println!(
        "without provider  {}",
        match view.spec.without_provider {
            WithoutProvider::Exempt => "exempt",
            WithoutProvider::AdminRenews => "an admin renews them",
        }
    );
    let exempt: BTreeSet<_> = view.spec.exempt_groups.iter().copied().collect();
    println!("exempt groups     {}", names.group_list(&exempt));
    println!("exempt devices    {}", view.spec.exempt_devices.len());
    if view.providers == 0 && view.spec.without_provider == WithoutProvider::Exempt {
        println!("no sign-in provider is configured: no device expires");
    }
    for device in &view.devices {
        println!(
            "{:<20}  {:<20}  {}  {}",
            device.name.as_str(),
            device.owner_name,
            if device.expired {
                format!("expired {}", Timestamp(device.due))
            } else {
                format!("expires {}", Timestamp(device.due))
            },
            if device.sign_in {
                "its person signs in"
            } else {
                "an admin renews it"
            }
        );
    }
    Ok(())
}
