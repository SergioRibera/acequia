//! Installing updates on a desktop or server: which package this
//! installation came from, and the platform's own tool to install the next
//! one ([`acequia_tunnel::update`] decides what and when).
//!
//! Nothing of a command comes from the release manifest: the programs are
//! absolute paths, the arguments fixed, and the package a file the service
//! named itself in its owner-only state directory. The service is
//! restarted by the package (or right after it on macOS), and what
//! installs it must outlive that restart: on Linux it runs in a unit of
//! its own, on macOS in a process group of its own, and on Windows the
//! Installer service does the work.

#[cfg(target_os = "linux")]
#[path = "update/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "update/macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "update/windows.rs"]
mod platform;

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::{Output, Stdio};

use acequia_tunnel::update::manifest::PackageKind;
use acequia_tunnel::update::{DISTRIBUTION, InstallError, InstallMethod, Installer};
use tokio::process::Command;

/// Bytes of a tool's output kept for the log.
const OUTPUT_TAIL: usize = 2_000;

/// This host's package tool.
#[derive(Debug, Clone)]
pub(crate) struct HostInstaller {
    method: InstallMethod,
}

impl HostInstaller {
    /// Finds out which package the running executable came from.
    pub(crate) async fn detect() -> Self {
        let method = match (DISTRIBUTION, std::env::current_exe()) {
            (Some(name), _) => InstallMethod::Managed(name.to_owned()),
            (None, Ok(exe)) if exe.starts_with("/nix/store") => {
                InstallMethod::Managed("nix".to_owned())
            }
            (None, Ok(exe)) => platform::method(&exe).await,
            (None, Err(error)) => {
                tracing::debug!(%error, "the running executable is not known");
                InstallMethod::Manual
            }
        };
        tracing::debug!(?method, "how this installation is updated");
        Self { method }
    }
}

impl Installer for HostInstaller {
    fn method(&self) -> InstallMethod {
        self.method.clone()
    }

    fn install<'a>(
        &'a self,
        package: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), InstallError>> + Send + 'a>> {
        Box::pin(async move {
            match &self.method {
                InstallMethod::Package(target) => platform::install(target.kind, package).await,
                InstallMethod::Managed(_) | InstallMethod::Manual => Err(InstallError::Unsupported),
            }
        })
    }
}

/// Runs `command` (named `tool` in errors) to its end.
async fn run(tool: &'static str, mut command: Command) -> Result<Output, InstallError> {
    command
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|source| InstallError::Start { tool, source })
}

/// `Ok` when `output` says `tool` succeeded, or one of `also` (its codes for
/// a success that wants a reboot).
fn succeeded(tool: &'static str, output: &Output, also: &[i32]) -> Result<(), InstallError> {
    if output.status.success()
        || output
            .status
            .code()
            .is_some_and(|code| also.contains(&code))
    {
        return Ok(());
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let text = text.trim();
    let start = text
        .char_indices()
        .map(|(index, _)| index)
        .find(|index| text.len() - index <= OUTPUT_TAIL)
        .unwrap_or(0);
    Err(InstallError::Failed {
        tool,
        status: output.status,
        output: text.get(start..).unwrap_or_default().to_owned(),
    })
}

/// A package of another platform's format reached this one: a bug the type
/// of [`InstallMethod`] cannot rule out.
fn foreign(kind: PackageKind) -> InstallError {
    tracing::error!(kind = kind.as_str(), "a package format of another platform");
    InstallError::Unsupported
}
