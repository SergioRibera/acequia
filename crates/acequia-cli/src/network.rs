//! `acequia-cli network`: the saved networks of this device and switching
//! between them (design/networks.md).

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use acequia_core::OrgId;
use acequia_ipc::{
    Client, ClientError, Event, IpcError, NetworkInfo, NetworkLabel, NetworkState, Networks, Reply,
    Request, SwitchConfirmation, SwitchStep, Topics,
};
use clap::Subcommand;

use crate::CliError;

/// How long `network switch` waits for the target to come up.
const SWITCH_WAIT: Duration = Duration::from_secs(20);

/// Saved-network commands.
#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// The saved networks; `*` marks the active one.
    List,
    /// Make another saved network the active one.
    Switch {
        /// Its name, domain or organization id.
        network: String,
        /// Switch even when it stops the exit node in use or the kill
        /// switch blocks internet until the network is up.
        #[arg(long)]
        yes: bool,
        /// Return once the switch started.
        #[arg(long)]
        no_wait: bool,
    },
    /// Go back to the network a switch under way left.
    Cancel,
    /// Forget a saved network: its key, identity and netmap. By default
    /// its organization is first asked to remove this device.
    Remove {
        /// Its name, domain or organization id.
        network: String,
        /// Keep this device registered with the organization (an admin
        /// removes it later).
        #[arg(long)]
        keep_device: bool,
    },
    /// Rename a saved network on this device (never sent anywhere).
    Rename {
        /// Its name, domain or organization id.
        network: String,
        /// The new name, 1 to 32 characters.
        label: String,
    },
    /// Check now whether a network waiting for approval was approved.
    Check {
        /// Its name, domain or organization id.
        network: String,
    },
}

/// Runs a network command; returns its output.
///
/// # Errors
///
/// [`CliError`].
pub fn run(client: &Client, command: NetworkCommand) -> Result<String, CliError> {
    match command {
        NetworkCommand::List => Ok(networks_table(&networks(client)?)),
        NetworkCommand::Switch {
            network,
            yes,
            no_wait,
        } => {
            let target = find(&networks(client)?, &network)?;
            switch(client, &target, yes, !no_wait)
        }
        NetworkCommand::Cancel => {
            expect(client.request(&Request::CancelSwitch)?, "switching back")?;
            Ok("switching back\n".to_owned())
        }
        NetworkCommand::Remove {
            network,
            keep_device,
        } => {
            let target = find(&networks(client)?, &network)?;
            let reply = client.request(&Request::RemoveNetwork {
                id: target.id,
                leave: !keep_device,
            })?;
            expect(reply, "removed")?;
            let how = if keep_device {
                "; the organization still lists this device"
            } else {
                "; the organization was asked to remove this device"
            };
            Ok(format!("removed {}{how}\n", target.label))
        }
        NetworkCommand::Rename { network, label } => {
            let target = find(&networks(client)?, &network)?;
            let label = NetworkLabel::try_from(label).map_err(|error| CliError::Argument {
                what: "network name",
                reason: error.to_string(),
            })?;
            expect(
                client.request(&Request::RenameNetwork {
                    id: target.id,
                    label: label.clone(),
                })?,
                "renamed",
            )?;
            Ok(format!("{} is now {label}\n", target.domain))
        }
        NetworkCommand::Check { network } => {
            let target = find(&networks(client)?, &network)?;
            expect(
                client.request(&Request::CheckNetwork { id: target.id })?,
                "checking",
            )?;
            Ok(format!("checking {}; see `network list`\n", target.label))
        }
    }
}

fn expect(reply: Reply, _what: &str) -> Result<(), CliError> {
    match reply {
        Reply::Done | Reply::Switching => Ok(()),
        _ => Err(CliError::UnexpectedReply),
    }
}

fn networks(client: &Client) -> Result<Networks, CliError> {
    match client.request(&Request::Networks)? {
        Reply::Networks(networks) => Ok(*networks),
        _ => Err(CliError::UnexpectedReply),
    }
}

/// The saved network `query` names: its organization id, label or domain
/// (case-insensitive), or a unique prefix of its id.
fn find(networks: &Networks, query: &str) -> Result<NetworkInfo, CliError> {
    let query = query.trim();
    if let Ok(id) = query.parse::<OrgId>()
        && let Some(found) = networks.get(id)
    {
        return Ok(found.clone());
    }
    let matching: Vec<&NetworkInfo> = networks
        .networks
        .iter()
        .filter(|network| {
            network.label.as_str().eq_ignore_ascii_case(query)
                || network.domain.to_string().eq_ignore_ascii_case(query)
                || (query.len() >= 4 && network.id.to_string().starts_with(query))
        })
        .collect();
    match matching.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::Argument {
            what: "network",
            reason: format!("no saved network matches `{query}` (see `network list`)"),
        }),
        _ => Err(CliError::Argument {
            what: "network",
            reason: format!("`{query}` matches several networks; use the domain or the id"),
        }),
    }
}

fn switch(
    client: &Client,
    target: &NetworkInfo,
    yes: bool,
    wait: bool,
) -> Result<String, CliError> {
    let events = if wait {
        Some(client.subscribe(Topics {
            state: true,
            ..Topics::default()
        })?)
    } else {
        None
    };
    let request = Request::SwitchNetwork {
        id: target.id,
        confirmed: yes,
    };
    match client.request(&request) {
        Ok(Reply::Switching) => {}
        Ok(Reply::NeedsConfirmation(confirmation)) => {
            return Err(CliError::Refused(confirm_text(&confirmation)));
        }
        Ok(_) => return Err(CliError::UnexpectedReply),
        Err(ClientError::Service(IpcError::Network(error))) => {
            return Err(CliError::Refused(format!("{}: {error}", target.label)));
        }
        Err(error) => return Err(error.into()),
    }
    let Some(events) = events else {
        return Ok(format!("switching to {}\n", target.label));
    };
    let deadline = Instant::now() + SWITCH_WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(format!(
                "switching to {}; still connecting, see `acequia-cli status`\n",
                target.label
            ));
        }
        match events.recv_timeout(left)? {
            Some(Event::NetworkSwitched { to, .. }) if to == Some(target.id) => {
                return Ok(format!(
                    "switched to {} ({})\n",
                    target.label, target.domain
                ));
            }
            Some(Event::SwitchProgress(progress)) if progress.to == target.id => {
                if let SwitchStep::Unreachable { next_attempt } = progress.step {
                    return Ok(format!(
                        "{} does not answer; trying again in {next_attempt} s (the device stays in it, `network cancel` goes back)\n",
                        target.label
                    ));
                }
            }
            Some(Event::State(status))
                if status.network == Some(target.id) && status.switch.is_none() =>
            {
                return Ok(format!(
                    "switched to {} ({})\n",
                    target.label, target.domain
                ));
            }
            _ => {}
        }
    }
}

fn confirm_text(confirmation: &SwitchConfirmation) -> String {
    let mut text = String::from("switching ");
    if let Some(exit) = &confirmation.exit_node {
        let _ = write!(text, "stops using the exit node {exit}");
        if confirmation.kill_switch_blocks {
            text.push_str(" and ");
        }
    }
    if confirmation.kill_switch_blocks {
        text.push_str("lets the kill switch block internet until the network is up");
    }
    text.push_str("; pass --yes to switch anyway");
    text
}

/// The saved networks, one per line.
#[must_use]
pub fn networks_table(networks: &Networks) -> String {
    if networks.networks.is_empty() {
        return "no saved networks; join one with `acequia-cli login`\n".to_owned();
    }
    let mut text = String::new();
    for network in &networks.networks {
        let marker = if networks.active == Some(network.id) {
            '*'
        } else {
            ' '
        };
        let _ = writeln!(
            text,
            "{marker} {:<20} {:<28} {:<16} {}",
            network.label,
            network.domain,
            network.device_name,
            state_word(network.state, network.attention),
        );
    }
    let _ = writeln!(
        text,
        "{} of {} networks saved",
        networks.networks.len(),
        acequia_ipc::MAX_NETWORKS
    );
    text
}

const fn state_word(state: NetworkState, attention: bool) -> &'static str {
    match state {
        NetworkState::Active => "active",
        NetworkState::Dormant => "saved",
        NetworkState::Pending => "waiting for approval",
        NetworkState::Approved if attention => "approved",
        NetworkState::Approved => "saved",
        NetworkState::NeedsLogin => "sign in again",
        NetworkState::Revoked => "removed by the organization",
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{DeviceName, OrgDomain, OrgSigningKey};

    use super::*;

    fn network(seed: u8, label: &str, domain: &str, state: NetworkState) -> NetworkInfo {
        NetworkInfo {
            id: OrgSigningKey::from_secret(&[seed; 32])
                .public_key()
                .org_id(),
            label: NetworkLabel::try_from(label).unwrap(),
            org_name: None,
            domain: OrgDomain::try_from(domain).unwrap(),
            account: None,
            device_name: DeviceName::try_from("laptop").unwrap(),
            state,
            last_active: None,
            attention: false,
        }
    }

    #[test]
    fn networks_are_found_by_label_domain_or_id() {
        let work = network(1, "Trabajo", "acme.example", NetworkState::Active);
        let home = network(2, "Casa", "home.example", NetworkState::Dormant);
        let networks = Networks {
            networks: vec![work.clone(), home.clone()],
            active: Some(work.id),
        };
        assert_eq!(find(&networks, "casa").unwrap(), home);
        assert_eq!(find(&networks, "acme.example").unwrap(), work);
        assert_eq!(find(&networks, &home.id.to_string()).unwrap(), home);
        assert_eq!(find(&networks, &home.id.to_string()[..8]).unwrap(), home);
        assert!(find(&networks, "nowhere").is_err());
        let table = networks_table(&networks);
        assert!(table.starts_with("* Trabajo"));
        assert!(table.contains("2 of 10 networks saved"));
    }
}
