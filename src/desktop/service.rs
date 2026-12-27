//! Starting the client service again after quitting the app stopped it.

use std::time::Duration;

use acequia_ipc::{Client, Request};
use zbus::proxy::MethodFlags;

use zbus::{Connection, OwnedObjectPath, Proxy};

const UNIT: &str = "acequia-service.service";
const SYSTEMD: &str = "org.freedesktop.systemd1";
/// The person may have to type a password, where no rule spares it.
const PATIENCE: Duration = Duration::from_secs(120);

/// How long a service asked to stop may still answer.
const STOPPING: Duration = Duration::from_secs(1);

/// Starts the service on a thread of its own if it is installed, meant to
/// run and stopped. One that answers is looked at twice: the app may have
/// been quit just before it was opened again.
pub(super) fn start_if_stopped() {
    let spawned = std::thread::Builder::new()
        .name("acequia-service-start".into())
        .spawn(|| {
            let answers = || Client::default().request(&Request::Status).is_ok();
            if answers() {
                std::thread::sleep(STOPPING);
                if answers() {
                    return;
                }
            }
            match zbus::block_on(start()) {
                Ok(true) => log::info!("the service was stopped; started it"),
                Ok(false) => {}
                Err(error) => log::warn!("cannot start the service: {error}"),
            }
        });
    if let Err(error) = spawned {
        log::warn!("cannot look at the service: {error}");
    }
}

/// `false` when there is nothing to start: it is starting already, or
/// somebody keeps it from running.
async fn start() -> zbus::Result<bool> {
    let bus = zbus::connection::Builder::system()
        .method_timeout(PATIENCE)
        .build()
        .await?;
    let manager = Proxy::new(
        &bus,
        SYSTEMD,
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await?;
    if !is_stopped(&bus, &manager).await? {
        return Ok(false);
    }
    let _: Option<OwnedObjectPath> = manager
        .call_with_flags(
            "StartUnit",
            MethodFlags::ALLOW_INTERACTIVE_AUTH,
            &(UNIT, "replace"),
        )
        .await?;
    Ok(true)
}

async fn is_stopped(bus: &Connection, manager: &Proxy<'_>) -> zbus::Result<bool> {
    let path: OwnedObjectPath = manager.call("LoadUnit", &(UNIT,)).await?;
    let unit = Proxy::new(bus, SYSTEMD, path, "org.freedesktop.systemd1.Unit").await?;
    let load: String = unit.get_property("LoadState").await?;
    let active: String = unit.get_property("ActiveState").await?;
    let file: String = unit.get_property("UnitFileState").await?;
    Ok(needs_start(&load, &active, &file))
}

/// Whether a unit in this state is meant to run and does not. Starting one
/// that is still stopping waits for it to end.
fn needs_start(load: &str, active: &str, file: &str) -> bool {
    load == "loaded"
        && matches!(active, "inactive" | "deactivating" | "failed")
        && file != "disabled"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_that_ended_or_is_ending_is_started() {
        for active in ["inactive", "deactivating", "failed"] {
            assert!(needs_start("loaded", active, "enabled"), "{active}");
        }
        for active in ["active", "activating", "reloading"] {
            assert!(!needs_start("loaded", active, "enabled"), "{active}");
        }
        assert!(!needs_start("loaded", "inactive", "disabled"));
        assert!(!needs_start("masked", "inactive", "masked"));
    }
}
