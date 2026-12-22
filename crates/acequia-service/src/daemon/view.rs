//! The read side of the daemon: the tunnel core's read model
//! ([`acequia_tunnel::status`]) published to the service's IPC
//! subscribers, with the [`Gate`] that decides who may change state and
//! read what concerns the device's owner.

use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use acequia_dns::Resolver;
use acequia_ipc::diagnostics::{BuildInfo, Detail, PlatformInfo, crash};
use acequia_ipc::{Access, Event, Topics, codec};
use acequia_tunnel::status::{Audience, EventSink, HostReport};
pub(crate) use acequia_tunnel::status::{Core, DnsCore, self_device};
use istmo_plugins::EventPublisher;

use crate::ipc::{Caller, Gate};
use crate::logs::LogRing;

/// The read model plus who it is published to.
#[derive(Debug)]
pub(crate) struct Shared {
    model: acequia_tunnel::status::Shared,
    sink: Arc<IpcSink>,
    /// Where the service's panic hook records crashes.
    crash_dir: PathBuf,
}

impl std::borrow::Borrow<acequia_tunnel::status::Shared> for Shared {
    fn borrow(&self) -> &acequia_tunnel::status::Shared {
        &self.model
    }
}

impl Deref for Shared {
    type Target = acequia_tunnel::status::Shared;

    fn deref(&self) -> &Self::Target {
        &self.model
    }
}

impl Shared {
    pub(crate) fn new(
        core: Core,
        gate: Gate,
        resolver: Arc<Resolver>,
        logs: Arc<LogRing>,
        crash_dir: PathBuf,
    ) -> Self {
        let model = acequia_tunnel::status::Shared::new(core, resolver, logs);
        {
            use acequia_core::control::analytics::{
                COMPONENT_SERVICE, FORM_DESKTOP, PRODUCT_CLIENT,
            };
            model
                .analytics()
                .set_inventory(acequia_tunnel::analytics::inventory_facts(
                    &platform(),
                    PRODUCT_CLIENT,
                    FORM_DESKTOP,
                ));
            model.analytics().record_start(
                COMPONENT_SERVICE,
                &acequia_tunnel::analytics::crash_times(&crash_dir),
            );
        }
        let sink = Arc::new(IpcSink {
            publisher: OnceLock::new(),
            gate: RwLock::new(gate),
        });
        model.set_sink(Arc::clone(&sink) as Arc<dyn EventSink>);
        Self {
            model,
            sink,
            crash_dir,
        }
    }

    /// What the service adds to a diagnostics report: its build, the
    /// platform as istmo samples it (never the device's name or ids) and
    /// the crashes it recorded.
    pub(crate) fn host_report(&self) -> HostReport {
        HostReport {
            build: BuildInfo::current(crate::SERVICE_COMPONENT, env!("CARGO_PKG_VERSION")),
            platform: platform(),
            crashes: crash::read(&self.crash_dir),
            exits: Vec::new(),
        }
    }

    pub(crate) fn set_publisher(&self, publisher: EventPublisher) {
        if self.sink.publisher.set(publisher).is_err() {
            tracing::warn!("event publisher set twice; keeping the first");
        }
    }

    pub(crate) fn set_gate(&self, gate: Gate) {
        *self
            .sink
            .gate
            .write()
            .unwrap_or_else(PoisonError::into_inner) = gate;
    }

    /// Who may change state now.
    pub(crate) fn gate(&self) -> Gate {
        self.sink.gate()
    }
}

/// The service's IPC subscribers.
#[derive(Debug)]
struct IpcSink {
    publisher: OnceLock<EventPublisher>,
    gate: RwLock<Gate>,
}

impl IpcSink {
    fn gate(&self) -> Gate {
        self.gate
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for IpcSink {
    /// Subscribers allowed [`Access::Account`] are checked at this moment:
    /// the operator may have changed since they subscribed.
    fn publish(&self, event: &Event, wants: fn(Topics) -> bool, audience: Audience) {
        let Some(publisher) = self.publisher.get() else {
            return;
        };
        if publisher.subscribers() == 0 {
            return;
        }
        let bytes = match codec::encode(event) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(%error, "cannot encode an IPC event");
                return;
            }
        };
        let gate = match audience {
            Audience::Everyone => None,
            Audience::Account => Some(self.gate()),
        };
        if let Err(error) = publisher.publish_to(&bytes, |subscriber| {
            crate::ipc::topics(subscriber.topics()).is_some_and(wants)
                && gate
                    .as_ref()
                    .is_none_or(|gate| Caller::from(subscriber.peer()).may(Access::Account, gate))
        }) {
            tracing::debug!(%error, "IPC event not published");
        }
    }
}

/// The platform as istmo samples it: OS, version, architecture, model,
/// CPU cores and memory; the device's name and vendor id are left out.
fn platform() -> PlatformInfo {
    let info = istmo_plugins::device_info_sample();
    let mut details = vec![Detail::new("cpu cores", info.cpu_cores.to_string())];
    details.extend(info.model.map(|model| Detail::new("model", model)));
    details.extend(
        info.manufacturer
            .map(|manufacturer| Detail::new("manufacturer", manufacturer)),
    );
    details.extend(
        info.ram_total_bytes
            .map(|bytes| Detail::new("memory", format!("{} MiB", bytes / (1024 * 1024)))),
    );
    PlatformInfo {
        os: info.os_name,
        os_version: info.os_version,
        arch: info.arch,
        details,
    }
}
