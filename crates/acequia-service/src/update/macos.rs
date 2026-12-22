//! macOS: `installer`, then a restart of the launchd daemon, which the
//! package leaves running the old executable when it was already loaded.

use std::path::Path;

use acequia_tunnel::update::manifest::{PackageKind, PackageTarget, Product};
use acequia_tunnel::update::{InstallError, InstallMethod};
use tokio::process::Command;

use super::{foreign, run, succeeded};

/// The launchd daemon the package registers.
const DAEMON: &str = "system/acequia-service";

/// The products, by the bundle the package installs.
const PRODUCTS: [(&str, Product); 2] = [
    ("/Applications/Acequia.app", Product::Client),
    ("/Applications/Acequia Node.app", Product::Node),
];

/// The package whose bundle holds `exe`.
#[expect(
    clippy::unused_async,
    reason = "Linux asks package managers; every platform answers the same way"
)]
pub(super) async fn method(exe: &Path) -> InstallMethod {
    PRODUCTS
        .into_iter()
        .find(|(bundle, _)| exe.starts_with(bundle))
        .map_or(InstallMethod::Manual, |(_, product)| {
            InstallMethod::Package(PackageTarget::here(product, PackageKind::Pkg))
        })
}

/// Installs `package`, then has launchd replace this process.
pub(super) async fn install(kind: PackageKind, package: &Path) -> Result<(), InstallError> {
    const INSTALLER: &str = "installer";
    const LAUNCHCTL: &str = "launchctl";
    match kind {
        PackageKind::Pkg => {}
        PackageKind::Deb | PackageKind::Rpm | PackageKind::Archlinux | PackageKind::Msi => {
            return Err(foreign(kind));
        }
    }
    let mut command = Command::new("/usr/sbin/installer");
    command
        .arg("-pkg")
        .arg(package)
        .args(["-target", "/"])
        .process_group(0);
    succeeded(INSTALLER, &run(INSTALLER, command).await?, &[])?;
    let mut command = Command::new("/bin/launchctl");
    command.args(["kickstart", "-k", DAEMON]).process_group(0);
    succeeded(LAUNCHCTL, &run(LAUNCHCTL, command).await?, &[])
}
