//! `acequia-cli`: the command line of the acequia client service.
//!
//! Every command is one or a few IPC requests to the service
//! (`acequia-ipc`); this crate links nothing privileged and runs as the
//! invoking user. Reads (`status`, `peers`, `dns status`, `logs`) work for
//! every local user; changes need an administrator or the operator
//! (`set operator`). `admin …` relays the coordinator's admin API through
//! the service ([`admin`]): it acts as the device's owner, so it also needs
//! an administrator or the operator, and the coordinator then decides by
//! that person's roles.
//!
//! The app can offer the same commands (`acequia <command>`) by calling
//! [`run`] with its arguments.

pub mod admin;
mod format;

use std::io::{self, BufRead as _, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use acequia_core::{CoordinatorKey, DeviceName, InviteCode};
use acequia_ipc::{
    Client, ClientError, CoordinatorTarget, Event, ExitNode, Login, LoginState, MAX_PEERS_PAGE,
    OperatorName, PeerInfo, PreferencesUpdate, Reply, Request, Status, Topics,
};
use clap::{Parser, Subcommand};

pub use format::{dns_status, peers_table, status_report};

/// How long `login` waits for the registration by default.
const LOGIN_WAIT: Duration = Duration::from_secs(30);

/// acequia command line.
#[derive(Debug, Parser)]
#[command(name = "acequia-cli", version, about)]
pub struct Cli {
    /// Directory of the service's socket, when it is not istmo's default.
    #[arg(long, global = true)]
    pub socket_dir: Option<PathBuf>,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// Commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Connect: start the control session and bring the tunnel up.
    Up,
    /// Disconnect: remove the tunnel, routes and DNS settings.
    Down,
    /// The node's state.
    Status,
    /// Peers of the netmap.
    Peers,
    /// Register this device with an invite code.
    Login {
        /// The invite code, or `-` to read it from standard input (a code
        /// on the command line is visible to other local users in the
        /// process list).
        code: String,
        /// Device name to ask for (default: the service's `device_name`).
        #[arg(long)]
        name: Option<String>,
        /// Coordinator address (default: the service's configuration).
        #[arg(long, requires = "coordinator_key")]
        coordinator: Option<SocketAddr>,
        /// Coordinator transport key (64 hex digits).
        #[arg(long, requires = "coordinator")]
        coordinator_key: Option<String>,
        /// Return once the service accepted the code, without waiting for
        /// the registration.
        #[arg(long)]
        no_wait: bool,
    },
    /// Forget this device's identity, key and netmap.
    Logout,
    /// DNS.
    Dns {
        /// The DNS command.
        #[command(subcommand)]
        command: DnsCommand,
    },
    /// Show a peer's addresses to check it answers (the service has no
    /// ping request yet: use the system `ping` with them).
    Ping {
        /// Peer name, mesh name or address.
        peer: String,
    },
    /// Change a setting.
    Set {
        /// The setting.
        #[command(subcommand)]
        setting: Setting,
    },
    /// The latest service log lines.
    Logs {
        /// Lines to show.
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: u16,
    },
    /// Administer the organization: access rules, change requests, access
    /// checks and roles, as this device's owner.
    Admin {
        /// The admin command.
        #[command(subcommand)]
        command: admin::AdminCommand,
    },
}

/// DNS commands.
#[derive(Debug, Subcommand)]
pub enum DnsCommand {
    /// Stub, system integration, blocklists and counters.
    Status,
}

/// Settings.
#[derive(Debug, Subcommand)]
pub enum Setting {
    /// The local account allowed to change the service without being an
    /// administrator.
    Operator {
        /// Account name; omit with `--clear`.
        user: Option<String>,
        /// Remove the operator.
        #[arg(long, conflicts_with = "user")]
        clear: bool,
    },
    /// Whether the system resolver is pointed at the stub.
    AcceptDns {
        /// `true` or `false`.
        #[arg(action = clap::ArgAction::Set)]
        accept: bool,
    },
    /// Exit node (stored; not routed yet).
    ExitNode {
        /// Device id, or `none`.
        device: String,
    },
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Talking to the service failed or it refused.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// An argument is invalid.
    #[error("invalid {what}: {reason}")]
    Argument {
        /// Which argument.
        what: &'static str,
        /// Why.
        reason: String,
    },
    /// The service answered something this command did not expect.
    #[error("unexpected reply from the service")]
    UnexpectedReply,
    /// Writing the output failed.
    #[error("cannot write the output")]
    Output(#[source] io::Error),
    /// Reading standard input failed.
    #[error("cannot read the invite code from standard input")]
    Input(#[source] io::Error),
    /// The registration did not finish.
    #[error("login failed: {0}")]
    Login(String),
    /// No peer matches.
    #[error("no peer matches `{0}`")]
    NoSuchPeer(String),
    /// The command needs a part that is not built yet.
    #[error("{0}")]
    Unavailable(&'static str),
    /// The coordinator refused an admin command.
    #[error("{0}")]
    Refused(String),
}

/// Runs `cli`, writing its output to `out` (blocking).
///
/// # Errors
///
/// [`CliError`] when the service is unreachable, refuses or a command
/// fails.
pub fn run(cli: Cli, out: &mut impl Write) -> Result<(), CliError> {
    let mut endpoint = acequia_ipc::endpoint();
    #[cfg(unix)]
    if let Some(dir) = &cli.socket_dir {
        endpoint = endpoint.with_directory(dir);
    }
    let client = Client::from(endpoint);
    let write =
        |out: &mut dyn Write, text: &str| out.write_all(text.as_bytes()).map_err(CliError::Output);
    match cli.command {
        Command::Up => {
            expect_done(&client.request(&Request::Up)?)?;
            write(out, "up: connecting\n")
        }
        Command::Down => {
            expect_done(&client.request(&Request::Down)?)?;
            write(out, "down: tunnel removed\n")
        }
        Command::Status => write(out, &status_report(&status(&client)?)),
        Command::Peers => write(out, &peers_table(&all_peers(&client)?)),
        Command::Login {
            code,
            name,
            coordinator,
            coordinator_key,
            no_wait,
        } => {
            let login = login_request(&code, name, coordinator, coordinator_key)?;
            login_and_wait(&client, &login, (!no_wait).then_some(LOGIN_WAIT), out)
        }
        Command::Logout => {
            expect_done(&client.request(&Request::Logout)?)?;
            write(out, "logged out\n")
        }
        Command::Dns {
            command: DnsCommand::Status,
        } => match client.request(&Request::Dns)? {
            Reply::Dns(dns) => write(out, &dns_status(&dns)),
            _ => Err(CliError::UnexpectedReply),
        },
        Command::Ping { peer } => {
            let peers = all_peers(&client)?;
            let found = find_peer(&peers, &peer).ok_or(CliError::NoSuchPeer(peer))?;
            write(out, &peers_table(std::slice::from_ref(found)))?;
            Err(CliError::Unavailable(
                "the service has no ping request yet; ping the addresses above with the system ping",
            ))
        }
        Command::Set { setting } => {
            let request = setting_request(setting)?;
            expect_done(&client.request(&request)?)?;
            write(out, "done\n")
        }
        Command::Logs { lines } => match client.request(&Request::Logs { lines })? {
            Reply::Logs(lines) => {
                let mut text = lines.join("\n");
                if !text.is_empty() {
                    text.push('\n');
                }
                write(out, &text)
            }
            _ => Err(CliError::UnexpectedReply),
        },
        Command::Admin { command } => write(out, &admin::run(&client, command)?),
    }
}

fn expect_done(reply: &Reply) -> Result<(), CliError> {
    match reply {
        Reply::Done => Ok(()),
        _ => Err(CliError::UnexpectedReply),
    }
}

fn status(client: &Client) -> Result<Status, CliError> {
    match client.request(&Request::Status)? {
        Reply::Status(status) => Ok(*status),
        _ => Err(CliError::UnexpectedReply),
    }
}

/// Every peer, page by page.
fn all_peers(client: &Client) -> Result<Vec<PeerInfo>, CliError> {
    let mut peers = Vec::new();
    loop {
        let offset = u32::try_from(peers.len()).unwrap_or(u32::MAX);
        let Reply::Peers(page) = client.request(&Request::Peers {
            offset,
            limit: MAX_PEERS_PAGE,
        })?
        else {
            return Err(CliError::UnexpectedReply);
        };
        let done = page.peers.is_empty()
            || page.offset + u32::try_from(page.peers.len()).unwrap_or(u32::MAX) >= page.total;
        peers.extend(page.peers);
        if done {
            return Ok(peers);
        }
    }
}

/// The peer `query` names: its name, mesh name, id or an address.
fn find_peer<'a>(peers: &'a [PeerInfo], query: &str) -> Option<&'a PeerInfo> {
    let query = query.trim_end_matches('.').to_ascii_lowercase();
    peers.iter().find(|peer| {
        peer.name.as_str() == query
            || peer.fqdn.as_deref() == Some(query.as_str())
            || peer.id.to_string() == query
            || peer.ipv6.to_string() == query
            || peer.ipv4.is_some_and(|v4| v4.to_string() == query)
    })
}

fn login_request(
    code: &str,
    name: Option<String>,
    coordinator: Option<SocketAddr>,
    coordinator_key: Option<String>,
) -> Result<Request, CliError> {
    let code = if code == "-" {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(CliError::Input)?;
        line
    } else {
        code.to_owned()
    };
    let code = code
        .trim()
        .parse::<InviteCode>()
        .map_err(|error| CliError::Argument {
            what: "invite code",
            reason: error.to_string(),
        })?;
    let name = name
        .map(|name| {
            DeviceName::try_from(name).map_err(|error| CliError::Argument {
                what: "device name",
                reason: error.to_string(),
            })
        })
        .transpose()?;
    let coordinator = match (coordinator, coordinator_key) {
        (Some(address), Some(key)) => Some(CoordinatorTarget {
            address,
            key: key
                .trim()
                .parse::<CoordinatorKey>()
                .map_err(|_| CliError::Argument {
                    what: "coordinator key",
                    reason: "expected 64 hex digits".to_owned(),
                })?,
        }),
        _ => None,
    };
    Ok(Request::Login(Box::new(Login {
        code,
        name,
        coordinator,
    })))
}

/// Sends the login and, with `wait`, follows the state until the device is
/// registered or the login failed.
fn login_and_wait(
    client: &Client,
    login: &Request,
    wait: Option<Duration>,
    out: &mut impl Write,
) -> Result<(), CliError> {
    // Subscribe first so the outcome cannot slip between the two requests.
    let events = match wait {
        Some(_) => Some(client.subscribe(Topics {
            state: true,
            peers: false,
            ..Topics::default()
        })?),
        None => None,
    };
    expect_done(&client.request(login)?)?;
    let (Some(events), Some(wait)) = (events, wait) else {
        return out
            .write_all(b"login: code accepted; registering\n")
            .map_err(CliError::Output);
    };
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(CliError::Login(
                "the coordinator did not answer in time; see `acequia-cli status`".to_owned(),
            ));
        }
        let Some(Event::State(status)) = events.recv_timeout(left)? else {
            continue;
        };
        match &status.login {
            LoginState::LoggedIn(device) => {
                let text = format!("logged in as {}.{}\n", device.name, device.domain);
                return out.write_all(text.as_bytes()).map_err(CliError::Output);
            }
            LoginState::LoggedOut => {
                return Err(CliError::Login(
                    status
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "registration ended".to_owned()),
                ));
            }
            LoginState::Registering => {}
        }
    }
}

fn setting_request(setting: Setting) -> Result<Request, CliError> {
    Ok(match setting {
        Setting::Operator { user, clear } => {
            let user = match (user, clear) {
                (Some(user), false) => {
                    Some(
                        OperatorName::try_from(user).map_err(|error| CliError::Argument {
                            what: "account name",
                            reason: error.to_string(),
                        })?,
                    )
                }
                (None, true) => None,
                _ => {
                    return Err(CliError::Argument {
                        what: "operator",
                        reason: "name an account or pass --clear".to_owned(),
                    });
                }
            };
            Request::SetOperator { user }
        }
        Setting::AcceptDns { accept } => Request::SetPreferences(PreferencesUpdate {
            accept_dns: Some(accept),
            exit_node: None,
        }),
        Setting::ExitNode { device } => {
            let exit_node = if device == "none" {
                ExitNode::None
            } else {
                ExitNode::Device(device.parse().map_err(|_| CliError::Argument {
                    what: "device id",
                    reason: "expected `<org>/<id>` or `none`".to_owned(),
                })?)
            };
            Request::SetPreferences(PreferencesUpdate {
                accept_dns: None,
                exit_node: Some(exit_node),
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands() {
        let cli = Cli::parse_from(["acequia-cli", "set", "operator", "alice"]);
        assert!(matches!(
            setting_request(match cli.command {
                Command::Set { setting } => setting,
                other => panic!("{other:?}"),
            })
            .unwrap(),
            Request::SetOperator { user: Some(name) } if name.as_str() == "alice"
        ));
        let cli = Cli::parse_from(["acequia-cli", "set", "operator", "--clear"]);
        let Command::Set { setting } = cli.command else {
            panic!()
        };
        assert_eq!(
            setting_request(setting).unwrap(),
            Request::SetOperator { user: None }
        );
        let cli = Cli::parse_from(["acequia-cli", "set", "accept-dns", "false"]);
        let Command::Set { setting } = cli.command else {
            panic!()
        };
        assert!(matches!(
            setting_request(setting).unwrap(),
            Request::SetPreferences(PreferencesUpdate {
                accept_dns: Some(false),
                ..
            })
        ));
        assert!(Cli::try_parse_from(["acequia-cli", "set", "operator", "-rf"]).is_err());
        assert!(
            Cli::try_parse_from(["acequia-cli", "login", "x", "--coordinator", "1.2.3.4:5"])
                .is_err(),
            "address and key go together"
        );
    }

    #[test]
    fn invalid_arguments_are_refused_before_any_request() {
        assert!(matches!(
            login_request("not-a-code", None, None, None),
            Err(CliError::Argument {
                what: "invite code",
                ..
            })
        ));
        assert!(matches!(
            setting_request(Setting::Operator {
                user: Some("a b".to_owned()),
                clear: false
            }),
            Err(CliError::Argument { .. })
        ));
        assert!(matches!(
            setting_request(Setting::ExitNode {
                device: "nope".to_owned()
            }),
            Err(CliError::Argument { .. })
        ));
    }
}
