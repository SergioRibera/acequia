//! `acequia update`: what the service knows about newer versions, a check
//! asked for, and installing one.

use std::fmt::Write as _;
use std::io::Write;
use std::thread::sleep;
use std::time::{Duration, Instant};

use acequia_ipc::updates::{CHECK_WAIT, UpdatePhase, UpdateStatus, UpdateSupport};
use acequia_ipc::{Client, ClientError, IpcError, Reply, Request};

use super::{CliError, UpdateCommand, expect_done};

/// How long an install may take: the download and the package manager,
/// whose scripts restart the service.
const INSTALL_WAIT: Duration = Duration::from_secs(45 * 60);
/// How long the service may be away while it restarts.
const RESTART_WAIT: Duration = Duration::from_secs(120);
/// Between two looks at what the service is doing.
const POLL: Duration = Duration::from_millis(500);

/// Runs an update command (blocking).
pub(super) fn run(
    client: &Client,
    command: Option<UpdateCommand>,
    out: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        None => print(out, &report(&updates(client, &Request::Updates)?)),
        Some(UpdateCommand::Check) => check(client, out),
        Some(UpdateCommand::Install) => install(client, out),
    }
}

fn print(out: &mut impl Write, text: &str) -> Result<(), CliError> {
    out.write_all(text.as_bytes()).map_err(CliError::Output)
}

fn updates(client: &Client, request: &Request) -> Result<UpdateStatus, CliError> {
    match client.request(request)? {
        Reply::Updates(status) => Ok(*status),
        _ => Err(CliError::UnexpectedReply),
    }
}

fn check(client: &Client, out: &mut impl Write) -> Result<(), CliError> {
    let mut status = updates(client, &Request::CheckUpdates)?;
    let until = Instant::now() + CHECK_WAIT;
    while status.phase == UpdatePhase::Checking && Instant::now() < until {
        sleep(POLL);
        status = updates(client, &Request::Updates)?;
    }
    if let UpdatePhase::Failed(problem) = &status.phase {
        return Err(CliError::Update(problem.to_string()));
    }
    print(out, &report(&status))
}

fn install(client: &Client, out: &mut impl Write) -> Result<(), CliError> {
    let before = updates(client, &Request::Updates)?;
    let Some(available) = &before.available else {
        return Err(CliError::Update(
            "no newer version is known; look for one with `acequia update check`".to_owned(),
        ));
    };
    let UpdateSupport::Installs { .. } = &before.support else {
        return Err(CliError::Update(by_hand(&before.support, &available.page)));
    };
    let version = &available.version;
    let reply = client.request(&Request::InstallUpdate {
        version: version.clone(),
    });
    if matches!(&reply, Err(ClientError::Service(IpcError::Denied))) {
        return Err(CliError::Update(
            "only an administrator of this computer can install an update".to_owned(),
        ));
    }
    expect_done(&reply?)?;
    print(out, &format!("downloading acequia {version}\n"))?;

    let until = Instant::now() + INSTALL_WAIT;
    let mut installing = false;
    let mut away: Option<Instant> = None;
    while Instant::now() < until {
        sleep(POLL);
        let status = match updates(client, &Request::Updates) {
            Ok(status) => status,
            // The package restarts the service.
            Err(CliError::Client(ClientError::Transport(error))) => {
                if away.get_or_insert_with(Instant::now).elapsed() > RESTART_WAIT {
                    return Err(CliError::Client(ClientError::Transport(error)));
                }
                continue;
            }
            Err(error) => return Err(error),
        };
        away = None;
        if status.current == *version {
            return print(out, &format!("acequia {version} is running\n"));
        }
        match &status.phase {
            UpdatePhase::Failed(problem) => return Err(CliError::Update(problem.to_string())),
            UpdatePhase::Installing if !installing => {
                installing = true;
                print(out, "installing; the service restarts\n")?;
            }
            UpdatePhase::Idle | UpdatePhase::Off => {
                return Err(CliError::Update(format!(
                    "acequia {version} is no longer the version offered; check again"
                )));
            }
            UpdatePhase::Checking | UpdatePhase::Downloading | UpdatePhase::Installing => {}
        }
    }
    Err(CliError::Update(
        "the install is taking too long; see `acequia update` and the service log".to_owned(),
    ))
}

/// Why this installation has to be updated some other way, and how.
fn by_hand(support: &UpdateSupport, page: &str) -> String {
    match support {
        UpdateSupport::Installs { .. } => {
            "an administrator installs it with `acequia update install`".to_owned()
        }
        UpdateSupport::Managed { by } => format!("{by} manages this installation: update it there"),
        UpdateSupport::Unverifiable => format!(
            "this build has no release key to verify a package with: download it from {page}"
        ),
        UpdateSupport::Manual => format!("download it from {page}"),
    }
}

/// `acequia update` output.
fn report(status: &UpdateStatus) -> String {
    let mut out = format!("version:   {}\n", status.current);
    let mut row = |name: &str, value: &str| {
        let _ = writeln!(out, "{:<10} {value}", format!("{name}:"));
    };
    if let Some(required) = &status.required {
        row(
            "required",
            &format!("{required} or newer, by a rule of your organization"),
        );
    }
    match &status.available {
        Some(available) => {
            let claim = if available.verified {
                ""
            } else {
                " (not verified)"
            };
            row("available", &format!("{}{claim}", available.version));
            row("details", &available.page);
            row(
                "install",
                &match &status.support {
                    UpdateSupport::Installs { automatic: true } => {
                        "by itself, or now with `acequia update install`".to_owned()
                    }
                    support => by_hand(support, &available.page),
                },
            );
        }
        None if status.checked_at.is_some() => row("available", "nothing newer"),
        None => {}
    }
    match &status.phase {
        UpdatePhase::Off => row("checks", "off"),
        UpdatePhase::Idle if status.checked_at.is_none() => row("checks", "none finished yet"),
        UpdatePhase::Idle => {}
        UpdatePhase::Checking => row("now", "looking for a newer version"),
        UpdatePhase::Downloading => row("now", "downloading"),
        UpdatePhase::Installing => row("now", "installing"),
        UpdatePhase::Failed(problem) => row("failed", &problem.to_string()),
    }
    out
}

#[cfg(test)]
mod tests {
    use acequia_ipc::updates::{AvailableUpdate, UpdateProblem};

    use super::*;

    #[test]
    fn reports_say_what_can_be_done() {
        let mut status = UpdateStatus {
            current: "1.0.0".to_owned(),
            phase: UpdatePhase::Idle,
            ..UpdateStatus::default()
        };
        assert_eq!(
            report(&status),
            "version:   1.0.0\nchecks:    none finished yet\n"
        );
        status.checked_at = Some(1);
        assert_eq!(
            report(&status),
            "version:   1.0.0\navailable: nothing newer\n"
        );
        status.available = Some(AvailableUpdate {
            version: "1.1.0".to_owned(),
            page: "https://example.org/v1.1.0".to_owned(),
            verified: true,
        });
        status.required = "1.1.0".parse().ok();
        status.support = UpdateSupport::Installs { automatic: false };
        status.phase = UpdatePhase::Failed(UpdateProblem::Mismatch);
        assert_eq!(
            report(&status),
            "version:   1.0.0\n\
             required:  1.1.0 or newer, by a rule of your organization\n\
             available: 1.1.0\n\
             details:   https://example.org/v1.1.0\n\
             install:   an administrator installs it with `acequia update install`\n\
             failed:    the package is not the one the signed manifest names\n"
        );
        status.support = UpdateSupport::Managed {
            by: "nix".to_owned(),
        };
        assert!(report(&status).contains("nix manages this installation"));
    }
}
