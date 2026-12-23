//! What the server's operator does to many devices, to one person and to
//! old records. Every test runs on SQLite (in a file, so the command line
//! can open it) and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server
//! (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

#[path = "operator/revoke.rs"]
mod revoke;

#[path = "operator/retention.rs"]
mod retention;

#[path = "operator/erase.rs"]
mod erase;

#[path = "operator/export.rs"]
mod export;

#[path = "operator/doctor.rs"]
mod doctor;

#[path = "operator/scan.rs"]
mod scan;

#[path = "operator/classes.rs"]
mod classes;

use std::process::{Command, Output, Stdio};

use acequia_coordinator::model::{Device, UserName};
use acequia_core::control::admin::{Change, Effect, Role, RuleSpec, Selector, Target};
use acequia_core::{DeviceId, UserId};
use doctor::{
    a_port_in_use_is_told, a_sound_installation_has_no_errors, doctor_changes_nothing,
    old_backups_are_a_warning, other_schemas_are_told_apart,
    pools_larger_than_the_server_are_an_error, providers_and_the_public_page_are_read,
    what_does_not_belong_together_is_an_error,
};
use erase::{
    an_erased_person_is_named_nowhere, erasing_from_the_command_line_asks_first,
    late_analytics_of_removed_devices_go, others_with_the_name_inside_theirs_keep_it,
    the_only_owner_is_not_erased,
};
use export::{
    a_person_gets_everything_about_them, exports_go_to_new_files_only,
    the_directory_holds_no_secret,
};
use retention::{records_are_kept_unless_told_otherwise, records_past_their_retention_go};
use revoke::{
    a_plan_changes_nothing, every_criterion_narrows_the_selection, owners_keep_a_way_in,
    revocations_are_audited_and_told, the_command_line_asks_first,
};
use support::{Db, Harness};

macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::Harness::sqlite_file().await).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test]
                async fn $name() {
                    if let Some(harness) = super::Harness::new(super::Db::Postgres).await {
                        super::$name(harness).await;
                    }
                }
            )*
        }
    };
}

on_every_backend!(
    a_plan_changes_nothing,
    every_criterion_narrows_the_selection,
    owners_keep_a_way_in,
    revocations_are_audited_and_told,
    the_command_line_asks_first,
    records_are_kept_unless_told_otherwise,
    records_past_their_retention_go,
    an_erased_person_is_named_nowhere,
    others_with_the_name_inside_theirs_keep_it,
    the_only_owner_is_not_erased,
    erasing_from_the_command_line_asks_first,
    late_analytics_of_removed_devices_go,
    the_directory_holds_no_secret,
    a_person_gets_everything_about_them,
    exports_go_to_new_files_only,
    a_port_in_use_is_told,
    a_sound_installation_has_no_errors,
    doctor_changes_nothing,
    old_backups_are_a_warning,
    other_schemas_are_told_apart,
    pools_larger_than_the_server_are_an_error,
    providers_and_the_public_page_are_read,
    what_does_not_belong_together_is_an_error,
);

/// Registers a device of `person`, who holds `role`.
async fn holder(h: &Harness, device: &str, person: &str, role: Role) -> Device {
    let device = member(h, device, person).await;
    grant(h, device.owner, role).await;
    device
}

/// Registers a device of `person`, created as a member if missing.
async fn member(h: &Harness, device: &str, person: &str) -> Device {
    if h.admin.user(person).await.is_err() {
        h.admin
            .create_user(UserName::try_from(person).unwrap(), false, None)
            .await
            .unwrap();
    }
    h.device(device, person).await
}

async fn grant(h: &Harness, user: UserId, role: Role) {
    h.admin
        .apply_as_operator(Change::RoleSet {
            user,
            role,
            member: true,
        })
        .await
        .unwrap();
}

/// A rule letting `from` reach `to`.
fn allow(from: DeviceId, to: DeviceId) -> RuleSpec {
    let only = |device| Selector {
        any_of: vec![Target::Device(device)],
        except: Vec::new(),
    };
    RuleSpec {
        name: format!("{} to {}", from.local(), to.local()),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: only(from),
        reaches: only(to),
        ports: Vec::new(),
        schedule: None,
        requires: Vec::new(),
    }
}

/// The database's URL, for a second connection or process.
fn url(h: &Harness) -> String {
    h.postgres.clone().unwrap_or_else(|| {
        format!(
            "sqlite://{}?mode=rwc",
            h.dir.path().join("coordinator.db").display()
        )
    })
}

/// The analytics store's URL: the database itself on Postgres.
fn analytics_url(h: &Harness) -> String {
    h.postgres.clone().unwrap_or_else(|| {
        format!(
            "sqlite://{}?mode=rwc",
            h.dir.path().join("state").join("analytics.db").display()
        )
    })
}

/// Runs the command line on the harness's organization, with nobody at a
/// terminal to ask.
async fn command(h: &Harness, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_acequia-coordinator"));
    command
        .arg("--config")
        .arg(empty_config(h))
        .args(["--database-url", &url(h)])
        .arg("--state-dir")
        .arg(h.dir.path().join("state"))
        .args(args)
        .stdin(Stdio::null());
    tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap()
}

/// A configuration file of its own, so the machine's never applies.
fn empty_config(h: &Harness) -> std::path::PathBuf {
    let path = h.dir.path().join("config.toml");
    if !path.exists() {
        std::fs::write(&path, "").unwrap();
    }
    path
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}
