//! The app in the tray without a window: what the person still has to hear.

use std::rc::Rc;

use acequia::backend::mock::{MockBackend, MockConfig};
use acequia::backend::{Backend, BackendEvent, Notice, NoticeChannel};
use acequia::ui::shell::{PlatformHandle, Unattended};
use acequia::ui::store::SettingsFile;
use acequia_ipc::updates::{AvailableUpdate, UpdateStatus};

use crate::common::Recorder;

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(future)
}

fn notice(id: &str, channel: NoticeChannel) -> BackendEvent {
    BackendEvent::Notice(Notice {
        id: id.to_owned(),
        title: id.to_owned(),
        body: String::new(),
        action: None,
        link: "acequia://network".to_owned(),
        channel,
    })
}

#[test]
fn without_a_window_the_system_still_tells() {
    let platform = Rc::new(Recorder::default());
    let mut unattended = Unattended::new(PlatformHandle(platform.clone()), SettingsFile::default());
    run(async {
        unattended.handle(notice("act", NoticeChannel::Os)).await;
        unattended
            .handle(notice("know", NoticeChannel::Adaptive))
            .await;
        unattended
            .handle(notice("done", NoticeChannel::Snackbar))
            .await;
    });
    let told: Vec<String> = platform
        .notified
        .borrow()
        .iter()
        .map(|notice| notice.id.clone())
        .collect();
    assert_eq!(told, ["act", "know"]);
}

#[test]
fn a_new_version_is_told_once_without_a_window() {
    let dir = tempfile::tempdir().unwrap();
    let platform = Rc::new(Recorder::default());
    let settings = SettingsFile::in_dir(dir.path());
    let updates = UpdateStatus {
        available: Some(AvailableUpdate {
            version: "9.9.9".to_owned(),
            page: String::new(),
            verified: true,
        }),
        ..UpdateStatus::default()
    };
    // The second one is another run of the app.
    for _ in 0..2 {
        let mut unattended = Unattended::new(PlatformHandle(platform.clone()), settings.clone());
        run(unattended.handle(BackendEvent::Updates(updates.clone())));
    }
    assert_eq!(platform.notified.borrow().len(), 1);
}

#[test]
fn a_locked_connection_keeps_the_app_running_without_a_window() {
    let platform = Rc::new(Recorder::default());
    let backend = MockBackend::new(MockConfig::default());
    let mut unattended = Unattended::new(PlatformHandle(platform.clone()), SettingsFile::default());
    for locked in [true, true, false] {
        backend.with_world(|world| world.lock_connection(locked));
        let status = run(backend.status()).unwrap();
        run(unattended.handle(BackendEvent::Status(status)));
    }
    assert_eq!(
        platform.kept.borrow().as_slice(),
        [(true, true), (false, true)]
    );
}

#[test]
fn a_lock_is_applied_again_after_the_interface_was_there() {
    let platform = Rc::new(Recorder::default());
    let backend = MockBackend::new(MockConfig::default());
    let mut unattended = Unattended::new(PlatformHandle(platform.clone()), SettingsFile::default());
    backend.with_world(|world| world.lock_connection(true));
    let locked = run(backend.status()).unwrap();
    run(unattended.handle(BackendEvent::Status(locked.clone())));
    // The interface released it and closed, and it is locked again.
    unattended.yielded();
    run(unattended.handle(BackendEvent::Status(locked)));
    assert_eq!(
        platform.kept.borrow().as_slice(),
        [(true, true), (true, true)]
    );
}
