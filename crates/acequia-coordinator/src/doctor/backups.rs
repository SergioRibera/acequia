//! How old the newest backup is.

use std::path::Path;

use super::{Diagnosis, Held, Scope};
use crate::backup::{Manifest, read_manifest};
use crate::model::Timestamp;

const AREA: &str = "backups";
const DAY: i64 = 86_400;

pub(super) fn check(scope: &Scope, held: Option<&Held>, now: Timestamp, out: &mut Diagnosis) {
    let Some(dir) = &scope.backups else {
        out.skipped(
            AREA,
            "the coordinator does not know where they are kept: pass --backups <DIR>",
        );
        return;
    };
    let take = "take one with `acequia-coordinator backup <dir>` and schedule it \
                (docs/ops/backup.md)";
    let found = match manifests(dir) {
        Ok(found) => found,
        Err(error) => {
            out.error(
                AREA,
                format!("cannot read {}: {error}", dir.display()),
                "correct the directory, or run as a user who can read it",
            );
            return;
        }
    };
    let ours = found
        .iter()
        .filter(|manifest| held.is_none_or(|held| manifest.org == held.org.to_string()))
        .max_by_key(|manifest| manifest.created_at);
    let Some(newest) = ours else {
        out.error(
            AREA,
            format!("no backup of this organization in {}", dir.display()),
            take,
        );
        return;
    };
    let at = Timestamp(newest.created_at);
    let days = now.0.saturating_sub(at.0).div_euclid(DAY);
    if days > i64::from(scope.backup_max_age_days) {
        out.warning(AREA, format!("the newest is {days} days old ({at})"), take);
    } else {
        out.ok(
            AREA,
            format!("the newest is from {at}; `backup verify` checks that it restores"),
        );
    }
}

/// The manifests of `dir` and of the directories in it.
fn manifests(dir: &Path) -> std::io::Result<Vec<Manifest>> {
    let mut found: Vec<Manifest> = read_manifest(dir).into_iter().collect();
    for entry in std::fs::read_dir(dir)? {
        found.extend(read_manifest(&entry?.path()));
    }
    Ok(found)
}
