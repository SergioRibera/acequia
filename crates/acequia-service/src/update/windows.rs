//! Windows: `msiexec` for MSI installs. The Installer service stops this
//! one, replaces it and starts it again, whatever happens to the `msiexec`
//! started here.
//!
//! NSIS installs (an `Uninstall.exe` beside the executables) are only told
//! about updates: a silent NSIS run does not stop the service, so it cannot
//! replace its executable.

use std::path::{Path, PathBuf};

use acequia_tunnel::update::manifest::{PackageKind, PackageTarget, Product};
use acequia_tunnel::update::{InstallError, InstallMethod};
use tokio::process::Command;

use super::{foreign, run, succeeded};

/// `ERROR_SUCCESS_REBOOT_INITIATED` and `ERROR_SUCCESS_REBOOT_REQUIRED`.
const REBOOT: [i32; 2] = [1641, 3010];

/// The MSI that installed `exe` under Program Files.
#[expect(
    clippy::unused_async,
    reason = "Linux asks package managers; every platform answers the same way"
)]
pub(super) async fn method(exe: &Path) -> InstallMethod {
    let installed = std::env::var_os("ProgramFiles")
        .is_some_and(|programs| exe.starts_with(PathBuf::from(programs)));
    match exe.parent() {
        Some(dir) if installed && !dir.join("Uninstall.exe").exists() => {
            // Only the client carries the app.
            let product = if dir.join("acequia-app.exe").exists() {
                Product::Client
            } else {
                Product::Node
            };
            InstallMethod::Package(PackageTarget::here(product, PackageKind::Msi))
        }
        _ => InstallMethod::Manual,
    }
}

/// Installs `package` silently.
pub(super) async fn install(kind: PackageKind, package: &Path) -> Result<(), InstallError> {
    const TOOL: &str = "msiexec";
    match kind {
        PackageKind::Msi => {}
        PackageKind::Deb | PackageKind::Rpm | PackageKind::Archlinux | PackageKind::Pkg => {
            return Err(foreign(kind));
        }
    }
    let system =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut command = Command::new(system.join("System32").join("msiexec.exe"));
    command.arg("/i").arg(package).args(["/qn", "/norestart"]);
    succeeded(TOOL, &run(TOOL, command).await?, &REBOOT)
}
