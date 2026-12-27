//! Stopping the service because the person quits the app
//! ([`Request::StopService`](acequia_ipc::Request::StopService)).
//!
//! The service manager is asked, and not just this process ended: the unit
//! restarts whatever ends by itself. Only systemd is asked, since there the
//! app can start the service again; the next boot does as well.

use acequia_ipc::IpcError;

/// The service's own unit.
#[cfg(target_os = "linux")]
pub(crate) const SERVICE_UNIT: &str = "acequia-service.service";

/// Where `systemctl` may be; never `PATH`. The last one is NixOS.
#[cfg(target_os = "linux")]
const SYSTEMCTL: [&str; 3] = [
    "/usr/bin/systemctl",
    "/bin/systemctl",
    "/run/current-system/sw/bin/systemctl",
];

/// How long the reply has to reach the app before systemd ends the process.
#[cfg(target_os = "linux")]
const REPLY_GRACE: std::time::Duration = std::time::Duration::from_millis(300);

/// Has systemd stop this service once the reply is on its way. Only what can
/// be told beforehand is an error; the log has the rest.
#[cfg(target_os = "linux")]
pub(crate) fn stop() -> Result<(), IpcError> {
    let group = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    if !runs_as_the_unit(&group) {
        return Err(unmanaged());
    }
    let systemctl = SYSTEMCTL
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .ok_or_else(unmanaged)?;
    std::thread::Builder::new()
        .name("acequia-stop".to_owned())
        .spawn(move || {
            std::thread::sleep(REPLY_GRACE);
            tracing::info!("stopping: the person quit the app");
            ask_systemd(systemctl);
        })
        .map(drop)
        .map_err(|error| IpcError::Failed(format!("cannot stop the service: {error}")))
}

#[cfg(target_os = "linux")]
fn ask_systemd(systemctl: &str) {
    let output = std::process::Command::new(systemctl)
        .args(["--no-block", "stop", SERVICE_UNIT])
        .stdin(std::process::Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            let reason = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(reason = reason.trim(), "cannot stop the service");
        }
        Err(error) => tracing::warn!(%error, "cannot stop the service"),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn stop() -> Result<(), IpcError> {
    Err(unmanaged())
}

fn unmanaged() -> IpcError {
    IpcError::Invalid("the app could not start the service again here".to_owned())
}

/// Whether the control group in `group` (`/proc/self/cgroup`) is that of
/// the system's unit.
#[cfg(target_os = "linux")]
fn runs_as_the_unit(group: &str) -> bool {
    group
        .lines()
        .filter_map(|line| line.rsplit(':').next())
        .any(|path| path.starts_with("/system.slice/") && path.ends_with(SERVICE_UNIT))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn only_the_unit_of_the_system_is_stopped() {
        assert!(runs_as_the_unit(
            "0::/system.slice/acequia-service.service\n"
        ));
        for other in [
            "",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
            "0::/user.slice/user@1000.service/app.slice/acequia-service.service\n",
            "0::/system.slice/acequia-update.service\n",
        ] {
            assert!(!runs_as_the_unit(other), "{other}");
        }
    }
}
