//! The screens follow the service and the tunnel while nobody touches
//! them: changes made outside the app (the notification's button, the
//! command line, the coordinator, DNS traffic) show by time alone.

use std::time::Duration;

use acequia::backend::BackendHandle;
use acequia::backend::ipc::IpcBackend;
use acequia::backend::mock::Scenario;
use acequia::ui::nav::{Route, Tab};

use crate::common::Harness;
use crate::common::service::FakeService;
use crate::opts;

/// Waits real time, without any input, until `text` is on screen.
fn shows_in_time(h: &mut Harness, text: &str, within: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < within {
        if h.has(text) {
            return;
        }
        h.wait(20);
    }
    panic!(
        "{text} did not show within {within:?} without input; texts: {:?}",
        h.texts()
    );
}

/// Waits real time, without any input, until some text contains `part`.
fn shows_part_in_time(h: &mut Harness, part: &str, within: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < within {
        if h.has_part(part) {
            return;
        }
        h.wait(20);
    }
    panic!(
        "no text contains {part:?} within {within:?} without input; texts: {:?}",
        h.texts()
    );
}

fn desktop(route: Option<(Tab, Route)>) -> (tempfile::TempDir, FakeService, Harness) {
    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let h = Harness::with_backend(opts(Scenario::Member, route), backend);
    (dir, service, h)
}

/// The tunnel goes down and up from outside the app: M01 follows.
#[cfg(unix)]
#[test]
fn the_home_follows_the_service_without_input() {
    let (_dir, service, mut h) = desktop(None);
    shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
    service.set_up(false);
    shows_in_time(&mut h, "Desconectado", Duration::from_secs(3));
    service.set_up(true);
    shows_in_time(&mut h, "Conectado", Duration::from_secs(3));
}

/// What the desktop shell's tray does next to the window: its own state
/// subscription, reading the status and the networks on every event.
fn tray_like(dir: &std::path::Path) {
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir));
    std::thread::Builder::new()
        .name("test-tray".into())
        .spawn(move || {
            let Ok(stream) = client.subscribe(acequia_ipc::Topics {
                state: true,
                ..acequia_ipc::Topics::default()
            }) else {
                return;
            };
            while let Ok(event) = stream.recv_timeout(Duration::from_secs(30)) {
                if event.is_some() {
                    let _ = client.request(&acequia_ipc::Request::Status);
                    let _ = client.request(&acequia_ipc::Request::Networks);
                }
            }
        })
        .unwrap();
}

/// With the tray watching too, every change made outside the app still
/// shows, one after another.
#[cfg(unix)]
#[test]
fn the_home_follows_every_change_next_to_the_tray() {
    let (dir, service, mut h) = desktop(None);
    tray_like(dir.path());
    shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
    for _ in 0..4 {
        service.set_up(false);
        shows_in_time(&mut h, "Desconectado", Duration::from_secs(3));
        service.set_up(true);
        shows_in_time(&mut h, "Conectado", Duration::from_secs(3));
    }
}

/// The toggle answers at once with "Conectando", then the service's
/// state; a refusal goes back to where it was and says why.
#[cfg(unix)]
#[test]
fn the_toggle_shows_its_change_at_once() {
    let (_dir, service, mut h) = desktop(None);
    service.set_up(false);
    shows_in_time(&mut h, "Desconectado", Duration::from_secs(10));
    service.world.lock().unwrap().up_delay = Some(Duration::from_millis(1_500));
    h.click_toggle_of("Desconectado");
    shows_in_time(&mut h, "Conectando", Duration::from_millis(500));
    shows_in_time(&mut h, "Conectado", Duration::from_secs(5));

    {
        let mut world = service.world.lock().unwrap();
        world.up_refused = Some("no tunnel device".to_owned());
        world.up_delay = Some(Duration::from_millis(500));
    }
    // The card is taller with the address: its switch sits by the
    // device's name, the middle line.
    h.click_toggle_of("laptop");
    shows_in_time(&mut h, "Desconectado", Duration::from_millis(300));
    shows_part_in_time(&mut h, "No se pudo desconectar", Duration::from_secs(3));
    assert!(h.has("Conectado"), "{:?}", h.texts());
}

/// DNS counters move without any state change: the home row and the
/// DNS tab read the same numbers and refresh on their own.
#[cfg(unix)]
#[test]
fn dns_counters_follow_the_resolver() {
    let (_dir, service, mut h) = desktop(None);
    service.world.lock().unwrap().blocked_last_day = 2;
    shows_part_in_time(&mut h, "2 bloqueados en 24 h", Duration::from_secs(10));
    service.world.lock().unwrap().blocked_last_day = 5;
    shows_part_in_time(&mut h, "5 bloqueados en 24 h", Duration::from_secs(8));

    let (_dir, service, mut h) = desktop(Some((Tab::Dns, Route::Dns)));
    service.world.lock().unwrap().blocked_last_day = 3;
    shows_in_time(&mut h, "bloqueos, 24 h", Duration::from_secs(10));
    shows_in_time(&mut h, "3", Duration::from_secs(8));
    assert!(!h.has("6"), "{:?}", h.texts());
    service.world.lock().unwrap().blocked_last_day = 6;
    shows_in_time(&mut h, "6", Duration::from_secs(8));
}

/// The phone's tunnel (another process on Android) goes down from its
/// notification and up again: M01 follows without input.
#[test]
fn the_phone_home_follows_the_tunnel_without_input() {
    use acequia_ipc::{Reply, Request};

    let lab = crate::common::lab::Lab::start();
    let mut h = Harness::with_backend(
        crate::lab::phone(Some((Tab::Network, Route::Network))),
        lab.backend(),
    );
    shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
    assert!(matches!(lab.tell_phone(Request::Down), Ok(Reply::Done)));
    shows_in_time(&mut h, "Desconectado", Duration::from_secs(3));
    assert!(matches!(lab.tell_phone(Request::Up), Ok(Reply::Done)));
    shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
}
