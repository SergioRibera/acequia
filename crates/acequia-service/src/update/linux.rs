//! Linux: `apt-get`, `dnf`, `zypper`, `rpm` or `pacman`, whichever recorded
//! the installation, in a transient systemd unit.
//!
//! The package's scripts restart `acequia-service`, and systemd ends every
//! process of a unit it stops: a package manager started as a plain child
//! would be killed halfway through its own transaction. `systemd-run` gives
//! it a unit of its own; when that unit ends, however it ends, it starts
//! the service again in case the package left it stopped.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use acequia_tunnel::update::manifest::{PackageKind, PackageTarget, Product};
use acequia_tunnel::update::{InstallError, InstallMethod};
use tokio::process::Command;

use super::{foreign, run, succeeded};

/// Where programs are looked for; never `PATH`.
const PROGRAM_DIRS: [&str; 4] = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"];
/// How long asking a package database may take.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// The transient unit's name; `journalctl -u acequia-update` shows what the
/// package manager wrote.
const UNIT: &str = "acequia-update";
/// The service's own unit.
const SERVICE_UNIT: &str = "acequia-service.service";

/// The products, by package name; each lives in `/opt/<name>`.
const PRODUCTS: [(&str, Product); 2] = [
    ("acequia", Product::Client),
    ("acequia-node", Product::Node),
];

/// The package manager that recorded `exe` as part of one of our packages.
pub(super) async fn method(exe: &Path) -> InstallMethod {
    // Without systemd there is nothing to outlive the restart in.
    if !Path::new("/run/systemd/system").is_dir() || program("systemd-run").is_none() {
        return InstallMethod::Manual;
    }
    let Some((package, product)) = product_of(exe) else {
        return InstallMethod::Manual;
    };
    let queries: [(&'static str, &[&str], PackageKind); 3] = [
        ("dpkg-query", &["-S"], PackageKind::Deb),
        (
            "rpm",
            &["-qf", "--queryformat", "%{NAME}"],
            PackageKind::Rpm,
        ),
        ("pacman", &["-Qqo"], PackageKind::Archlinux),
    ];
    for (tool, args, kind) in queries {
        let Some(path) = program(tool) else { continue };
        let mut command = Command::new(path);
        command
            .args(args)
            .arg(exe)
            .env("LC_ALL", "C")
            .kill_on_drop(true);
        let Ok(Ok(output)) = tokio::time::timeout(QUERY_TIMEOUT, run(tool, command)).await else {
            continue;
        };
        if output.status.success() && owner(&String::from_utf8_lossy(&output.stdout)) == package {
            return InstallMethod::Package(PackageTarget::here(product, kind));
        }
    }
    InstallMethod::Manual
}

/// The package and product whose directory holds `exe`.
fn product_of(exe: &Path) -> Option<(&'static str, Product)> {
    PRODUCTS
        .into_iter()
        .find(|(name, _)| exe.starts_with(Path::new("/opt").join(name)))
}

/// The package a query names: `name: /path` (dpkg, with `:arch` after the
/// name on multiarch hosts) or the bare name.
fn owner(output: &str) -> &str {
    output.split([':', '\n']).next().unwrap_or_default().trim()
}

/// Installs `package` and waits for the outcome, if the service lives to
/// see it.
pub(super) async fn install(kind: PackageKind, package: &Path) -> Result<(), InstallError> {
    const TOOL: &str = "systemd-run";
    let runner = program(TOOL).ok_or(InstallError::Unsupported)?;
    let systemctl = program("systemctl").ok_or(InstallError::Unsupported)?;
    let manager = manager(kind, package, program)?;
    let mut command = Command::new(runner);
    command.args(unit_args(&systemctl)).args(manager);
    let output = run(TOOL, command).await?;
    succeeded(TOOL, &output, &[])
}

/// `systemd-run`'s own arguments, up to the command to run.
fn unit_args(systemctl: &Path) -> Vec<OsString> {
    let mut start = OsString::from("--property=ExecStopPost=-");
    start.push(systemctl);
    start.push(" --no-block start ");
    start.push(SERVICE_UNIT);
    let mut args: Vec<OsString> = [
        "--quiet",
        "--collect",
        "--wait",
        "--service-type=exec",
        "--description=acequia update",
        "--setenv=DEBIAN_FRONTEND=noninteractive",
        "--setenv=LC_ALL=C.UTF-8",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.push(format!("--unit={UNIT}").into());
    args.push(start);
    args.push("--".into());
    args
}

/// The package manager's command line for `package`, with the programs
/// `find` finds.
fn manager(
    kind: PackageKind,
    package: &Path,
    find: impl Fn(&'static str) -> Option<PathBuf>,
) -> Result<Vec<OsString>, InstallError> {
    let candidates: &[(&'static str, &[&str])] = match kind {
        PackageKind::Deb => &[
            (
                "apt-get",
                &[
                    "install",
                    "--yes",
                    "--option=DPkg::Lock::Timeout=300",
                    "--option=Dpkg::Options::=--force-confdef",
                    "--option=Dpkg::Options::=--force-confold",
                ],
            ),
            ("dpkg", &["--install", "--force-confdef", "--force-confold"]),
        ],
        PackageKind::Rpm => &[
            ("dnf", &["install", "--assumeyes"]),
            (
                "zypper",
                &["--non-interactive", "install", "--allow-unsigned-rpm"],
            ),
            ("rpm", &["--upgrade"]),
        ],
        PackageKind::Archlinux => &[("pacman", &["--upgrade", "--noconfirm"])],
        PackageKind::Pkg | PackageKind::Msi => return Err(foreign(kind)),
    };
    candidates
        .iter()
        .find_map(|(tool, args)| {
            let mut line = vec![find(tool)?.into_os_string()];
            line.extend(args.iter().map(OsString::from));
            line.push(package.as_os_str().to_owned());
            Some(line)
        })
        .ok_or(InstallError::Unsupported)
}

/// `name` in the system's program directories.
fn program(name: &'static str) -> Option<PathBuf> {
    PROGRAM_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_packages_directories_name_a_product() {
        let product = |path: &str| product_of(Path::new(path)).map(|(name, _)| name);
        assert_eq!(product("/opt/acequia/bin/acequia-service"), Some("acequia"));
        assert_eq!(
            product("/opt/acequia-node/bin/acequia-service"),
            Some("acequia-node")
        );
        assert_eq!(product("/usr/bin/acequia-service"), None);
        assert_eq!(product("/opt/acequia-fork/bin/acequia-service"), None);
    }

    #[test]
    fn owners_are_read_from_every_database() {
        assert_eq!(
            owner("acequia: /opt/acequia/bin/acequia-service\n"),
            "acequia"
        );
        assert_eq!(owner("acequia-node:amd64: /opt/x\n"), "acequia-node");
        assert_eq!(owner("acequia"), "acequia");
        assert_eq!(owner("acequia-node\n"), "acequia-node");
        assert_eq!(owner(""), "");
    }

    #[test]
    fn the_package_manager_present_gets_the_file() {
        let package = Path::new("/var/lib/acequia-service/updates/acequia-update.rpm");
        let line = |kind, present: &'static [&'static str]| {
            manager(kind, package, |name| {
                present
                    .contains(&name)
                    .then(|| Path::new("/usr/bin").join(name))
            })
        };
        let dnf = line(PackageKind::Rpm, &["rpm", "dnf"]).unwrap();
        assert_eq!(dnf.first().unwrap(), "/usr/bin/dnf");
        assert_eq!(dnf.last().unwrap(), package.as_os_str());
        let zypper = line(PackageKind::Rpm, &["rpm", "zypper"]).unwrap();
        assert_eq!(zypper.first().unwrap(), "/usr/bin/zypper");
        assert_eq!(
            line(PackageKind::Deb, &["dpkg"]).unwrap().first().unwrap(),
            "/usr/bin/dpkg"
        );
        assert!(line(PackageKind::Archlinux, &["apt-get"]).is_err());
        assert!(line(PackageKind::Msi, &["apt-get"]).is_err());
    }
}
