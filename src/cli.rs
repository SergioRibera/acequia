//! The command line of the acequia client service (feature `cli`, desktop
//! only): `acequia <command>`.
//!
//! Every command is one or a few IPC requests to the service
//! (`acequia-ipc`); this module links nothing privileged and runs as the
//! invoking user. Reads (`status`, `peers`, `dns status`, `logs`) work for
//! every local user. `login` and `sign-in` register the device for every
//! local user while nobody holds it (not registered, not registering, no
//! operator reserved by an administrator), and that user becomes its
//! operator; every other change, linking a sign-in to a registered device
//! included, needs an administrator or the operator (`set operator`).
//! `admin …` relays the coordinator's admin API through the service
//! ([`admin`]): it acts as the device's owner, so it also needs an
//! administrator or the operator, and the coordinator then decides by that
//! person's roles.
//!
//! [`main`] is the command line's entry point; [`is_command_line`] tells
//! the `acequia` binary whether its arguments are a command or a launch of
//! the app (`acequia acequia://join?…`).

pub mod admin;
mod format;
pub mod network;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub mod sign_in;
pub mod update;

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, BufRead as _, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use acequia_core::control::EnrollVia;
use acequia_core::control::admin::{AdminCall, AdminReply};
use acequia_core::{CoordinatorKey, DeviceName, InviteCode, InviteLink, JoinLink};
use acequia_ipc::diagnostics::DiagnosticsRequest;
use acequia_ipc::{
    Client, ClientError, CoordinatorTarget, EnrollRequest, EnrollTarget, Event, ExitNode,
    ExitNodeInfo, InvitePreview, IpcError, Join, Login, LoginState, MAX_PEERS_PAGE, OperatorName,
    PeerInfo, PreferencesUpdate, Reply, Request, Status, Topics,
};
use clap::{CommandFactory as _, Parser, Subcommand};

pub use format::{
    dns_history_table, dns_status, exit_nodes_table, metrics_report, peers_table, status_report,
};

/// `dns history`: clears, turns recording on or off, or lists.
fn dns_history(
    client: &Client,
    out: &mut dyn Write,
    limit: u32,
    search: Option<String>,
    clear: bool,
    record: Option<bool>,
) -> Result<(), CliError> {
    if clear {
        expect_done(&client.request(&Request::ClearDnsHistory)?)?;
        return out
            .write_all(b"DNS history cleared\n")
            .map_err(CliError::Output);
    }
    if let Some(record) = record {
        expect_done(&client.request(&Request::RecordDnsHistory { record })?)?;
        let said: &[u8] = if record {
            b"recording blocked names\n"
        } else {
            b"not recording blocked names; history cleared\n"
        };
        return out.write_all(said).map_err(CliError::Output);
    }
    let query = acequia_ipc::dns_history::DnsHistoryQuery {
        offset: 0,
        limit: limit.clamp(1, acequia_ipc::dns_history::MAX_DNS_HISTORY_PAGE),
        search,
    };
    match client.request(&Request::DnsHistory(query))? {
        Reply::DnsHistory(page) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            out.write_all(format::dns_history_table(&page, now).as_bytes())
                .map_err(CliError::Output)
        }
        _ => Err(CliError::UnexpectedReply),
    }
}

/// How long `login` waits for the registration by default.
const LOGIN_WAIT: Duration = Duration::from_secs(30);

/// acequia command line.
#[derive(Debug, Parser)]
#[command(name = "acequia", version, about, arg_required_else_help = true)]
pub struct Cli {
    /// Directory of the service's socket, when it is not istmo's default.
    #[arg(long, global = true)]
    pub socket_dir: Option<PathBuf>,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// Runs the command line on the process arguments: parses them (help,
/// version and usage errors exit through clap), runs the command and
/// reports a failure with its causes on standard error.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = io::stdout().lock();
    match run(cli, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut message = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                message.push_str(": ");
                message.push_str(&cause.to_string());
                source = cause.source();
            }
            eprintln!("acequia: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Whether arguments starting with `first` are a command line.
///
/// They are when `first` is a flag (`--help`, `--version`,
/// `--socket-dir`) or a command name. Anything else (an `acequia://` link,
/// a document path) is a launch of the app, which reads its arguments
/// itself.
#[must_use]
pub fn is_command_line(first: &OsStr) -> bool {
    let Some(first) = first.to_str() else {
        return false;
    };
    if first.starts_with('-') {
        return true;
    }
    let mut command = Cli::command();
    // Building adds clap's own `help` command.
    command.build();
    command.find_subcommand(first).is_some()
}

/// Commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Connect: start the control session and bring the tunnel up.
    Up,
    /// Disconnect: remove the tunnel, routes and DNS settings.
    Down,
    /// The node's state.
    Status {
        /// Also the tunnel's counters: traffic, drops by reason, held
        /// packets, tracked flows, dials and paths. Local only.
        #[arg(long)]
        metrics: bool,
    },
    /// Peers of the netmap.
    Peers,
    /// Register this device with an invite link or code, or with an open
    /// join link of a network that lets devices join by themselves. Any
    /// local user may while nobody holds the device, and becomes its
    /// operator.
    Login {
        /// The invite link (`acequia://join?…`, `https://…/invite#…`) or
        /// code, an open join link (the same spellings without a code:
        /// joins as a guest), or `-` to read it from standard input (an
        /// invite on the command line is visible to other local users in
        /// the process list). A link carries the coordinator and the keys
        /// to pin.
        code: String,
        /// Device name to ask for (default: the service's `device_name`).
        #[arg(long)]
        name: Option<String>,
        /// Coordinator address, for a code (default: the service's
        /// configuration).
        #[arg(long, requires = "coordinator_key")]
        coordinator: Option<SocketAddr>,
        /// Coordinator transport key (64 hex digits).
        #[arg(long, requires = "coordinator")]
        coordinator_key: Option<String>,
        /// Return once the service accepted the code, without waiting for
        /// the registration.
        #[arg(long)]
        no_wait: bool,
        /// Save the new network without switching to it when another one
        /// is active.
        #[arg(long)]
        no_switch: bool,
    },
    /// Sign in with one of the organization's identity providers: registers
    /// this device under your account, or makes this device's guest
    /// account yours when it is registered already.
    SignIn {
        /// The provider's id (default: the network's only provider).
        #[arg(long)]
        provider: Option<String>,
        /// The network's open join link (default: the service's
        /// coordinator, or this device's network once registered).
        link: Option<String>,
        /// Device name to ask for (default: the service's `device_name`).
        #[arg(long)]
        name: Option<String>,
        /// Coordinator address, without a link.
        #[arg(long, requires = "coordinator_key")]
        coordinator: Option<SocketAddr>,
        /// Coordinator transport key (64 hex digits).
        #[arg(long, requires = "coordinator")]
        coordinator_key: Option<String>,
        /// Print the sign-in page instead of opening the default browser.
        #[arg(long)]
        no_browser: bool,
        /// Return once the service accepted the registration.
        #[arg(long)]
        no_wait: bool,
    },
    /// Forget the active network: its key, identity and netmap (the
    /// organization still lists this device; `network remove` asks it to
    /// remove it).
    Logout,
    /// The saved networks: list, switch, remove, rename, check.
    Network {
        /// The network command.
        #[command(subcommand)]
        command: network::NetworkCommand,
    },
    /// DNS.
    Dns {
        /// The DNS command.
        #[command(subcommand)]
        command: DnsCommand,
    },
    /// Send one echo to a peer through the tunnel and show its round trip
    /// and path.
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
    /// Exit nodes: send this device's internet traffic through one, or
    /// offer this device as one.
    Exit {
        /// The exit-node command.
        #[command(subcommand)]
        command: ExitCommand,
    },
    /// The latest service log lines.
    Logs {
        /// Lines to show.
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: u16,
    },
    /// A diagnostics report to send to an administrator or to support:
    /// versions, the platform, the connection's state, counters, peers by
    /// path, recent log lines, errors and crashes. Addresses, keys,
    /// invitations and DNS names are never in it; names of devices,
    /// people, groups and the network only with `--include-names`.
    Diagnostics {
        /// Include the names of this device, its peers, their owners and
        /// groups and the network.
        #[arg(long)]
        include_names: bool,
        /// Write the report to this file instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Updates of acequia: the version running, a newer one, and what this
    /// installation can do about it.
    Update {
        /// Without one, what the service knows already.
        #[command(subcommand)]
        command: Option<UpdateCommand>,
    },
    /// Administer the organization: access rules, change requests, access
    /// checks and roles, as this device's owner.
    Admin {
        /// The admin command.
        #[command(subcommand)]
        command: admin::AdminCommand,
    },
}

/// Update commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum UpdateCommand {
    /// Look for a newer version now (administrators and the operator).
    Check,
    /// Have the service install the newer version it found
    /// (administrators). It restarts and restores the connection.
    Install,
}

/// Exit-node commands.
#[derive(Debug, Subcommand)]
pub enum ExitCommand {
    /// The exit nodes this device may use.
    List,
    /// Send this device's internet traffic through an exit node.
    Use {
        /// Its name or id.
        exit: String,
    },
    /// Send internet traffic directly again.
    Off,
    /// Whether printers, file servers and other devices of the network
    /// this computer is connected to stay reachable while an exit node is
    /// in use. Only private addresses: public ones always go through the
    /// exit node.
    LocalNetwork {
        /// `true` (the default) or `false`; omit to show it.
        #[arg(action = clap::ArgAction::Set)]
        allow: Option<bool>,
    },
    /// Offer this device as an exit node; a network admin approves it.
    /// Needs `[exit] enabled = true` in the service configuration.
    Advertise {
        /// Region label shown to admins (`fra`, `us-east`).
        #[arg(long)]
        region: String,
    },
    /// Stop offering this device as an exit node.
    Withdraw,
}

/// DNS commands.
#[derive(Debug, Subcommand)]
pub enum DnsCommand {
    /// Stub, system integration, blocklists and counters.
    Status,
    /// The names the DNS filter blocked on this device, last first. Kept
    /// on this device only; administrators and the operator only.
    History {
        /// Names to show, at most 500.
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: u32,
        /// Only names containing this text.
        #[arg(long)]
        search: Option<String>,
        /// Forget every name, here and on disk.
        #[arg(long, conflicts_with_all = ["search", "record"])]
        clear: bool,
        /// Record blocked names (`true`, the default) or stop and forget
        /// them (`false`).
        #[arg(long)]
        record: Option<bool>,
    },
}

/// Settings.
#[derive(Debug, Subcommand)]
pub enum Setting {
    /// The local account allowed to change the service without being an
    /// administrator (administrators only). Replaces the account that
    /// registered the device and reserves registration for this one.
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
    /// Exit node by id (`exit use` takes names too).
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
    /// A peer did not answer an echo.
    #[error("{0} did not answer")]
    NoAnswer(String),
    /// The command needs a part that is not built yet.
    #[error("{0}")]
    Unavailable(&'static str),
    /// The coordinator refused an admin command.
    #[error("{0}")]
    Refused(String),
    /// An update was not found or not installed.
    #[error("{0}")]
    Update(String),
    /// Writing a file failed.
    #[error("cannot write {}", path.display())]
    WriteFile {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
}

/// Runs `cli`, writing its output to `out` (blocking).
///
/// # Errors
///
/// [`CliError`] when the service is unreachable, refuses or a command
/// fails.
pub fn run(cli: Cli, out: &mut impl Write) -> Result<(), CliError> {
    let endpoint = acequia_ipc::endpoint();
    // Named pipes have no directory: the option only applies on Unix.
    #[cfg(unix)]
    let endpoint = match &cli.socket_dir {
        Some(dir) => endpoint.with_directory(dir),
        None => endpoint,
    };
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
        Command::Status { metrics } => {
            write(out, &status_report(&status(&client)?))?;
            write(out, &reauthentication_line(&client))?;
            write(out, suspension_line(&client))?;
            if !metrics {
                return Ok(());
            }
            match client.request(&Request::Metrics)? {
                Reply::Metrics(metrics) => write(out, &metrics_report(metrics.as_deref())),
                _ => Err(CliError::UnexpectedReply),
            }
        }
        Command::Peers => write(out, &peers_table(&all_peers(&client)?)),
        Command::Login {
            code,
            name,
            coordinator,
            coordinator_key,
            no_wait,
            no_switch,
        } => {
            let login = login_request(&code, name, coordinator, coordinator_key, !no_switch)?;
            if let Request::Join(join) = &login {
                inspect(&client, &join.link, out)?;
            }
            login_and_wait(&client, &login, (!no_wait).then_some(LOGIN_WAIT), out)
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        Command::SignIn {
            provider,
            link,
            name,
            coordinator,
            coordinator_key,
            no_browser,
            no_wait,
        } => {
            let request = sign_in_request(SignInArgs {
                provider,
                link,
                name,
                coordinator,
                coordinator_key,
                no_wait,
            })?;
            sign_in::sign_in(&client, request, sign_in::browser(no_browser), out)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        Command::SignIn { .. } => Err(CliError::Unavailable("sign-in needs a desktop browser")),
        Command::Logout => {
            expect_done(&client.request(&Request::Logout)?)?;
            write(out, "logged out\n")
        }
        Command::Dns {
            command: DnsCommand::Status,
        } => match client.request(&Request::Dns)? {
            Reply::Dns(dns) => {
                write(out, &dns_status(&dns))?;
                write(out, dns_filter_lock_line(&client))
            }
            _ => Err(CliError::UnexpectedReply),
        },
        Command::Dns {
            command:
                DnsCommand::History {
                    limit,
                    search,
                    clear,
                    record,
                },
        } => dns_history(&client, out, limit, search, clear, record),
        Command::Ping { peer } => {
            let peers = all_peers(&client)?;
            let found = find_peer(&peers, &peer).ok_or(CliError::NoSuchPeer(peer))?;
            let id = found.id;
            let name = found.fqdn.clone().unwrap_or_else(|| found.name.to_string());
            match client.request(&Request::Ping { peer: id })? {
                Reply::Pong(pong) => {
                    write(out, &format::pong_line(&name, &pong))?;
                    if pong.rtt.is_none() {
                        return Err(CliError::NoAnswer(name));
                    }
                    Ok(())
                }
                _ => Err(CliError::UnexpectedReply),
            }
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
        Command::Diagnostics {
            include_names,
            output,
        } => {
            let request = Request::Diagnostics(DiagnosticsRequest {
                include_names,
                log_lines: acequia_ipc::MAX_LOG_LINES,
            });
            let Reply::Diagnostics(report) = client.request(&request)? else {
                return Err(CliError::UnexpectedReply);
            };
            let text = report.to_text();
            match output {
                Some(path) => {
                    std::fs::write(&path, text).map_err(|source| CliError::WriteFile {
                        path: path.clone(),
                        source,
                    })?;
                    write(out, &format!("diagnostics written to {}\n", path.display()))
                }
                None => write(out, &text),
            }
        }
        Command::Update { command } => update::run(&client, command, out),
        Command::Admin { command } => write(out, &admin::run(&client, command)?),
        Command::Network { command } => write(out, &network::run(&client, command)?),
        Command::Exit { command } => write(out, &exit(&client, command)?),
    }
}

/// Runs an exit-node command; returns its output.
fn exit(client: &Client, command: ExitCommand) -> Result<String, CliError> {
    let select = |exit_node| {
        expect_done(&client.request(&Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(exit_node),
        }))?)
    };
    match command {
        ExitCommand::List => Ok(exit_nodes_table(&exit_nodes(client)?)),
        ExitCommand::Use { exit } => {
            let exits = exit_nodes(client)?;
            let found = exits
                .iter()
                .find(|node| node.name.as_str() == exit || node.id.to_string() == exit)
                .ok_or_else(|| CliError::Argument {
                    what: "exit node",
                    reason: format!(
                        "`{exit}` is not an exit node this device may use (see `exit list`)"
                    ),
                })?;
            select(ExitNode::Device(found.id))?;
            Ok(format!("internet traffic goes through {}\n", found.name))
        }
        ExitCommand::Off => {
            select(ExitNode::None)?;
            Ok("internet traffic goes directly\n".to_owned())
        }
        ExitCommand::LocalNetwork { allow } => {
            if let Some(allowed) = allow {
                expect_done(&client.request(&Request::SetLocalNetwork { allowed })?)?;
            }
            match client.request(&Request::LocalNetwork)? {
                Reply::LocalNetwork(local) if local.allowed => {
                    Ok("the local network stays reachable through an exit node\n".to_owned())
                }
                Reply::LocalNetwork(_) => {
                    Ok("the local network is not reachable through an exit node\n".to_owned())
                }
                _ => Err(CliError::UnexpectedReply),
            }
        }
        ExitCommand::Advertise { region } => {
            exit_admin(client, AdminCall::ExitAdvertise { region })?;
            Ok("advertised; a network admin has to approve it\n".to_owned())
        }
        ExitCommand::Withdraw => {
            exit_admin(client, AdminCall::ExitWithdraw)?;
            Ok("withdrawn\n".to_owned())
        }
    }
}

fn exit_nodes(client: &Client) -> Result<Vec<ExitNodeInfo>, CliError> {
    match client.request(&Request::ExitNodes)? {
        Reply::ExitNodes(exits) => Ok(exits),
        _ => Err(CliError::UnexpectedReply),
    }
}

fn exit_admin(client: &Client, call: AdminCall) -> Result<(), CliError> {
    match client.request(&Request::Admin(Box::new(call))) {
        Ok(Reply::Admin(reply)) if matches!(*reply, AdminReply::Done) => Ok(()),
        Ok(_) => Err(CliError::UnexpectedReply),
        Err(ClientError::Service(IpcError::Admin(error))) => {
            Err(CliError::Refused(error.to_string()))
        }
        Err(error) => Err(error.into()),
    }
}

const fn expect_done(reply: &Reply) -> Result<(), CliError> {
    match reply {
        Reply::Done => Ok(()),
        _ => Err(CliError::UnexpectedReply),
    }
}

/// What the network asks of this device's person; nothing when it asks
/// nothing, or when the service predates the question.
fn reauthentication_line(client: &Client) -> String {
    match client.request(&Request::Reauthentication) {
        Ok(Reply::Reauthentication(state)) => format::reauthentication(state, now()),
        _ => String::new(),
    }
}

/// Whether this device's person is suspended; nothing when they are not, or
/// when the service predates the question.
fn suspension_line(client: &Client) -> &'static str {
    match client.request(&Request::Suspension) {
        Ok(Reply::Suspension(state)) if state.suspended => {
            "access:      suspended; an administrator restores it\n"
        }
        _ => "",
    }
}

/// Whether the organization keeps the DNS filter on; nothing when it does
/// not, or when the service predates the question.
fn dns_filter_lock_line(client: &Client) -> &'static str {
    match client.request(&Request::DnsFilterLock) {
        Ok(Reply::DnsFilterLock(state)) if state.locked => {
            "locked:      your organization keeps the DNS filter on\n"
        }
        _ => "",
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or(0)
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

/// Shows what a link joins before joining it, and stops when the device
/// already belongs to an organization.
fn inspect(client: &Client, link: &InviteLink, out: &mut impl Write) -> Result<(), CliError> {
    let Reply::Invite(preview) = client.request(&Request::InspectInvite(Box::new(link.clone())))?
    else {
        return Err(CliError::UnexpectedReply);
    };
    let InvitePreview {
        name,
        domain,
        org,
        coordinator_key,
        coordinators,
        membership,
        ..
    } = *preview;
    let coordinators: Vec<String> = coordinators.iter().map(ToString::to_string).collect();
    // The name is the link's claim; the domain and the keys are what count.
    let name = name.map_or_else(String::new, |name| format!(" (calls itself \"{name}\")"));
    let text = format!(
        "network      {domain}{name}\norganization {org}\ncoordinator  {} (key {coordinator_key})\n",
        coordinators.join(", ")
    );
    out.write_all(text.as_bytes()).map_err(CliError::Output)?;
    membership
        .admits_join()
        .map_err(|error| ClientError::Service(IpcError::Join(error)).into())
}

fn login_request(
    invite: &str,
    name: Option<String>,
    coordinator: Option<SocketAddr>,
    coordinator_key: Option<String>,
    activate: bool,
) -> Result<Request, CliError> {
    let invite = if invite == "-" {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(CliError::Input)?;
        line
    } else {
        invite.to_owned()
    };
    let invite = invite.trim();
    let name = name
        .map(|name| {
            DeviceName::try_from(name).map_err(|error| CliError::Argument {
                what: "device name",
                reason: error.to_string(),
            })
        })
        .transpose()?;
    if invite.contains("://") {
        if coordinator.is_some() {
            return Err(CliError::Argument {
                what: "coordinator",
                reason: "an invite link names its coordinator; pass --coordinator only with a code"
                    .to_owned(),
            });
        }
        let link = invite
            .parse::<JoinLink>()
            .map_err(|error| CliError::Argument {
                what: "invite link",
                reason: error.to_string(),
            })?;
        return Ok(match link {
            JoinLink::Invite(link) => Request::Join(Box::new(Join {
                link,
                name,
                activate,
            })),
            JoinLink::Open(link) => Request::Enroll(Box::new(EnrollRequest {
                target: EnrollTarget {
                    link: Some(link),
                    ..EnrollTarget::default()
                },
                via: EnrollVia::Open,
                name,
                activate,
            })),
        });
    }
    let code = invite
        .parse::<InviteCode>()
        .map_err(|error| CliError::Argument {
            what: "invite code",
            reason: error.to_string(),
        })?;
    login_code(code, name, coordinator, coordinator_key, activate)
}

/// The arguments of `sign-in`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct SignInArgs {
    provider: Option<String>,
    link: Option<String>,
    name: Option<String>,
    coordinator: Option<SocketAddr>,
    coordinator_key: Option<String>,
    no_wait: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn sign_in_request(args: SignInArgs) -> Result<sign_in::SignIn, CliError> {
    let provider = args
        .provider
        .map(|id| {
            acequia_core::control::ProviderId::try_from(id).map_err(|error| CliError::Argument {
                what: "provider",
                reason: error.to_string(),
            })
        })
        .transpose()?;
    let name = args
        .name
        .map(|name| {
            DeviceName::try_from(name).map_err(|error| CliError::Argument {
                what: "device name",
                reason: error.to_string(),
            })
        })
        .transpose()?;
    let link = args
        .link
        .map(|text| {
            text.trim()
                .parse::<acequia_core::OpenLink>()
                .map_err(|error| CliError::Argument {
                    what: "join link",
                    reason: error.to_string(),
                })
        })
        .transpose()?;
    let coordinator = match (args.coordinator, args.coordinator_key) {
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
    if link.is_some() && coordinator.is_some() {
        return Err(CliError::Argument {
            what: "coordinator",
            reason: "a join link names its coordinator".to_owned(),
        });
    }
    Ok(sign_in::SignIn {
        provider,
        target: EnrollTarget {
            link,
            coordinator,
            org_key: None,
        },
        name,
        wait: (!args.no_wait).then_some(LOGIN_WAIT),
    })
}

fn login_code(
    code: InviteCode,
    name: Option<DeviceName>,
    coordinator: Option<SocketAddr>,
    coordinator_key: Option<String>,
    activate: bool,
) -> Result<Request, CliError> {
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
        org_key: None,
        activate,
    })))
}

/// Sends the login and, with `wait`, follows the state until the device is
/// registered or the login failed.
pub(crate) fn login_and_wait(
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
    match client.request(login) {
        Err(ClientError::Service(IpcError::Denied)) => {
            return Err(CliError::Login(
                "another account holds this device (registered, registering or reserved by an administrator); \
                 its operator or an administrator must log it out first, see `acequia status`"
                    .to_owned(),
            ));
        }
        reply => expect_done(&reply?)?,
    }
    let (Some(events), Some(wait)) = (events, wait) else {
        return out
            .write_all(b"login: code accepted; registering\n")
            .map_err(CliError::Output);
    };
    // With a network active, the new one registers aside: it shows up in
    // the saved networks, or the state says why it failed.
    let adding = match events.snapshot().first() {
        Some(Event::State(status)) if matches!(status.login, LoginState::LoggedIn(_)) => {
            Some(networks_saved(client)?)
        }
        _ => None,
    };
    // What the state said before this login: events the service published
    // before it took the request repeat it and say nothing about the outcome.
    let before_login = match events.snapshot().first() {
        Some(Event::State(status)) => login_failure(status),
        _ => None,
    };
    let mut registering = false;
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(CliError::Login(
                "the coordinator did not answer in time; see `acequia status`".to_owned(),
            ));
        }
        let event = events.recv_timeout(left)?;
        if let Some(before) = &adding {
            match event {
                Some(Event::NetworksChanged(networks)) => {
                    if let Some(added) = networks
                        .networks
                        .iter()
                        .find(|network| !before.contains(&network.id))
                    {
                        let pending = if added.state == acequia_ipc::NetworkState::Pending {
                            "; waiting for an admin's approval"
                        } else {
                            ""
                        };
                        let text = format!(
                            "added {} ({}) as {}{pending}\n",
                            added.label, added.domain, added.device_name
                        );
                        return out.write_all(text.as_bytes()).map_err(CliError::Output);
                    }
                }
                Some(Event::State(status)) => {
                    if let Some(failure) = login_failure(&status) {
                        return Err(CliError::Login(failure));
                    }
                }
                _ => {}
            }
            continue;
        }
        let Some(Event::State(status)) = event else {
            continue;
        };
        match &status.login {
            LoginState::LoggedIn(device) => {
                let mut text = format!("logged in as {}.{}\n", device.name, device.domain);
                if let Some(operator) = &status.operator {
                    let _ = writeln!(text, "operator:    {operator}");
                }
                return out.write_all(text.as_bytes()).map_err(CliError::Output);
            }
            LoginState::LoggedOut => {
                let failure = login_failure(&status);
                if registering || failure != before_login {
                    return Err(CliError::Login(
                        failure.unwrap_or_else(|| "registration ended".to_owned()),
                    ));
                }
            }
            LoginState::Registering => registering = true,
        }
    }
}

/// Why the last registration failed, as the state tells it.
fn login_failure(status: &Status) -> Option<String> {
    status
        .join_error
        .as_ref()
        .map(ToString::to_string)
        .or_else(|| status.enroll_error.as_ref().map(ToString::to_string))
        .or_else(|| status.last_error.clone())
}

/// The organizations of the saved networks.
fn networks_saved(client: &Client) -> Result<Vec<acequia_core::OrgId>, CliError> {
    match client.request(&Request::Networks)? {
        Reply::Networks(networks) => Ok(networks.networks.iter().map(|n| n.id).collect()),
        _ => Err(CliError::UnexpectedReply),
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
    fn tells_commands_from_app_launches() {
        for first in ["status", "login", "help", "--help", "-V", "--socket-dir"] {
            assert!(is_command_line(OsStr::new(first)), "{first}");
        }
        for first in [
            "acequia://join?v=1&p=AAAA",
            "https://example.org/invite#x",
            "stat",
        ] {
            assert!(!is_command_line(OsStr::new(first)), "{first}");
        }
    }

    #[test]
    fn parses_commands() {
        let cli = Cli::parse_from(["acequia", "set", "operator", "alice"]);
        assert!(matches!(
            setting_request(match cli.command {
                Command::Set { setting } => setting,
                other => panic!("{other:?}"),
            })
            .unwrap(),
            Request::SetOperator { user: Some(name) } if name.as_str() == "alice"
        ));
        let cli = Cli::parse_from(["acequia", "set", "operator", "--clear"]);
        let Command::Set { setting } = cli.command else {
            panic!()
        };
        assert_eq!(
            setting_request(setting).unwrap(),
            Request::SetOperator { user: None }
        );
        let cli = Cli::parse_from(["acequia", "set", "accept-dns", "false"]);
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
        assert!(Cli::try_parse_from(["acequia", "set", "operator", "-rf"]).is_err());
        assert!(
            Cli::try_parse_from(["acequia", "login", "x", "--coordinator", "1.2.3.4:5"]).is_err(),
            "address and key go together"
        );
        let cli = Cli::parse_from(["acequia", "exit", "use", "exit-fra"]);
        assert!(matches!(
            cli.command,
            Command::Exit {
                command: ExitCommand::Use { exit }
            } if exit == "exit-fra"
        ));
        assert!(Cli::try_parse_from(["acequia", "exit", "advertise"]).is_err());
        for (args, expected) in [
            (vec!["acequia", "exit", "local-network"], None),
            (
                vec!["acequia", "exit", "local-network", "false"],
                Some(false),
            ),
        ] {
            assert!(matches!(
                Cli::parse_from(args).command,
                Command::Exit {
                    command: ExitCommand::LocalNetwork { allow }
                } if allow == expected
            ));
        }
    }

    #[test]
    fn invalid_arguments_are_refused_before_any_request() {
        assert!(matches!(
            login_request("not-a-code", None, None, None, true),
            Err(CliError::Argument {
                what: "invite code",
                ..
            })
        ));
        assert!(matches!(
            login_request("acequia://join?v=1&p=AAAA", None, None, None, true),
            Err(CliError::Argument {
                what: "invite link",
                ..
            })
        ));
        assert!(matches!(
            login_request(
                "acequia://join?v=1&p=AAAA",
                None,
                Some("192.0.2.1:7447".parse().unwrap()),
                Some("00".repeat(32)),
                true
            ),
            Err(CliError::Argument {
                what: "coordinator",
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

    #[test]
    fn dns_history_lists_by_age_count_and_list() {
        use acequia_ipc::dns_history::{DnsBlock, DnsBlockSource, DnsHistoryPage};

        let cli = Cli::parse_from(["acequia", "dns", "history", "-n", "20"]);
        assert!(matches!(
            cli.command,
            Command::Dns {
                command: DnsCommand::History {
                    limit: 20,
                    clear: false,
                    ..
                }
            }
        ));
        assert!(
            Cli::try_parse_from(["acequia", "dns", "history", "--clear", "--search", "x"]).is_err()
        );
        let block = |name: &str, last_at: u64, count: u64, blocked_by: DnsBlockSource| DnsBlock {
            name: name.to_owned(),
            first_at: last_at,
            last_at,
            count,
            blocked_by,
        };
        let page = DnsHistoryPage {
            recording: true,
            total: 3,
            names: vec![
                block(
                    "ads.example",
                    10_000 - 180,
                    12,
                    DnsBlockSource::List {
                        origin: "https://lists.example".to_owned(),
                    },
                ),
                block("dns.google", 10_000 - 7_200, 1, DnsBlockSource::Local),
            ],
        };
        let table = format::dns_history_table(&page, 10_000);
        assert!(table.contains("ads.example"), "{table}");
        assert!(table.contains("3 min ago"), "{table}");
        assert!(table.contains("12 times"), "{table}");
        assert!(table.contains("https://lists.example"), "{table}");
        assert!(
            table.contains("2 h ago") && table.contains("1 time") && table.contains("local rule"),
            "{table}"
        );
        assert!(table.contains("(2 of 3 names)"), "{table}");
        let off = DnsHistoryPage::default();
        assert!(format::dns_history_table(&off, 1_000).contains("not recording"));
    }
}
