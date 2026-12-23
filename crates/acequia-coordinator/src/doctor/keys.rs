//! The key files: there, readable by their owner only, and those the
//! database expects.

use std::path::Path;

use istmo_plugins::private_files;

use super::{Diagnosis, Held, chain};
use crate::config::Settings;
use crate::keys::KeyError;

const AREA: &str = "keys";

pub(super) fn check(settings: &Settings, held: Option<&Held>, out: &mut Diagnosis) {
    let Settings {
        state_dir,
        key_file,
        transport_key_file,
        integrations_key_file,
        ..
    } = settings;
    match private_files::exposure(state_dir) {
        Ok(None) => {}
        Ok(Some(exposure)) => out.warning(
            AREA,
            format!("the state directory {}: {exposure}", state_dir.display()),
            "restrict it to the coordinator's user (chmod 700): the database inside holds \
             names and addresses",
        ),
        Err(error) => out.error(
            AREA,
            format!("cannot inspect {}: {error}", state_dir.display()),
            "run as the coordinator's user or as root, or correct state_dir",
        ),
    }
    owners(
        state_dir,
        [
            key_file.path(),
            transport_key_file.path(),
            integrations_key_file.path(),
        ],
        out,
    );

    match (key_file.load(), held) {
        (Ok(key), Some(held)) if key.public_key() != held.public_key => out.error(
            AREA,
            format!(
                "{} is not the key of the organization in the database",
                key_file.path().display()
            ),
            "restore the org.key that belongs to this database (docs/ops/backup.md)",
        ),
        (Ok(_), _) => out.ok(AREA, format!("{} is usable", key_file.path().display())),
        (Err(error), _) => broken(
            &error,
            "restore it from the backup: the organization cannot be opened without it, and \
             no other key replaces it",
            out,
        ),
    }
    match transport_key_file.load() {
        Ok(_) => out.ok(
            AREA,
            format!("{} is usable", transport_key_file.path().display()),
        ),
        Err(error) => broken(
            &error,
            "restore it from the backup, or copy it from another replica: nodes pin it",
            out,
        ),
    }
    let expected = held.and_then(|held| held.integrations_check.as_deref());
    match (integrations_key_file.load(), expected) {
        (Ok(key), Some(expected)) if key.check() != expected => out.error(
            AREA,
            format!(
                "{} is not the key webhook secrets are sealed under",
                integrations_key_file.path().display()
            ),
            "copy integrations.key from another replica or the backup",
        ),
        (Ok(_), _) => out.ok(
            AREA,
            format!("{} is usable", integrations_key_file.path().display()),
        ),
        (Err(KeyError::Missing { .. }), None) => out.skipped(
            AREA,
            "no integrations.key yet: it is created when the coordinator first needs it",
        ),
        (Err(error), _) => broken(
            &error,
            "copy it from another replica or restore it from the backup: webhook secrets do \
             not open without it",
            out,
        ),
    }
    for next in [
        transport_key_file.next().path().to_owned(),
        integrations_key_file.next().path().to_owned(),
    ] {
        if next.exists() {
            out.warning(
                AREA,
                format!("a key rotation is under way: {} exists", next.display()),
                "finish or cancel it (docs/ops/key-rotation.md)",
            );
        }
    }
}

fn broken(error: &KeyError, missing: &str, out: &mut Diagnosis) {
    let remedy = match error {
        KeyError::Missing { .. } => missing,
        KeyError::Permissions { .. } => "restrict it to its owner (chmod 600)",
        KeyError::NewerVersion { .. } => "run the release that wrote it, or a later one",
        KeyError::Exists { .. } | KeyError::Io { .. } => {
            "run as the coordinator's user or as root, and check the file"
        }
        KeyError::Malformed { .. } => "restore it from the backup",
    };
    let what = match error {
        // Its own text says to run `init`, which is not for an installation
        // that lost a key.
        KeyError::Missing { path } => format!("{} is missing", path.display()),
        KeyError::Exists { .. }
        | KeyError::Io { .. }
        | KeyError::Permissions { .. }
        | KeyError::Malformed { .. }
        | KeyError::NewerVersion { .. } => chain(error),
    };
    out.error(AREA, what, remedy);
}

/// Warns about files the service's user cannot open: owned by someone else
/// than the state directory.
#[cfg(unix)]
fn owners(state_dir: &Path, files: [&Path; 3], out: &mut Diagnosis) {
    use std::os::unix::fs::MetadataExt as _;
    let owner = |path: &Path| std::fs::metadata(path).ok().map(|found| found.uid());
    let Some(expected) = owner(state_dir) else {
        return;
    };
    for file in files {
        if let Some(uid) = owner(file)
            && uid != expected
        {
            out.warning(
                AREA,
                format!(
                    "{} belongs to user {uid} and the state directory to {expected}",
                    file.display()
                ),
                "give it to the user the coordinator runs as (chown)",
            );
        }
    }
}

#[cfg(not(unix))]
const fn owners(_state_dir: &Path, _files: [&Path; 3], _out: &mut Diagnosis) {}
