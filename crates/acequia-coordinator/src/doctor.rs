//! Checking an installation: configuration, database, keys, clock, ports,
//! public addresses, sign-in providers and backups.
//!
//! Nothing is changed: no file or database is created, no migration runs.
//! Findings never hold a secret: not a key, a password or a database URL.

mod backups;
mod config;
mod database;
mod keys;
mod network;

use std::fmt;
use std::path::PathBuf;

use crate::config::{ConfigError, Settings};
use crate::model::Timestamp;

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// As it should be.
    Ok,
    /// Not checked, and why.
    Skipped,
    /// It works, and something should be done about it.
    Warning,
    /// The coordinator or part of it does not work.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Ok => "ok",
            Self::Skipped => "skipped",
            Self::Warning => "warning",
            Self::Error => "error",
        })
    }
}

/// One thing checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What it is about (`database`).
    pub area: &'static str,
    /// How bad it is.
    pub severity: Severity,
    /// What was found.
    pub what: String,
    /// What to do about it, for warnings and errors.
    pub remedy: Option<String>,
}

/// Everything checked, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnosis {
    findings: Vec<Finding>,
}

impl Diagnosis {
    /// What [`Config`](crate::config::Config) rejected, as the only finding.
    #[must_use]
    pub fn of_rejected_config(error: &ConfigError) -> Self {
        let mut diagnosis = Self::default();
        config::rejected(error, &mut diagnosis);
        diagnosis
    }

    /// The findings.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// The worst severity found.
    #[must_use]
    pub fn worst(&self) -> Severity {
        self.findings
            .iter()
            .map(|finding| finding.severity)
            .max()
            .unwrap_or(Severity::Ok)
    }

    /// How many findings are of `severity`.
    #[must_use]
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }

    fn push(
        &mut self,
        area: &'static str,
        severity: Severity,
        what: impl Into<String>,
        remedy: Option<String>,
    ) {
        self.findings.push(Finding {
            area,
            severity,
            what: what.into(),
            remedy,
        });
    }

    fn ok(&mut self, area: &'static str, what: impl Into<String>) {
        self.push(area, Severity::Ok, what, None);
    }

    fn skipped(&mut self, area: &'static str, what: impl Into<String>) {
        self.push(area, Severity::Skipped, what, None);
    }

    fn warning(&mut self, area: &'static str, what: impl Into<String>, remedy: impl Into<String>) {
        self.push(area, Severity::Warning, what, Some(remedy.into()));
    }

    fn error(&mut self, area: &'static str, what: impl Into<String>, remedy: impl Into<String>) {
        self.push(area, Severity::Error, what, Some(remedy.into()));
    }
}

/// What to check besides the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// Only the values of the configuration: no file, database or network.
    pub config_only: bool,
    /// The directory backups are kept in, each in one of its own.
    pub backups: Option<PathBuf>,
    /// Days after which the newest backup is too old.
    pub backup_max_age_days: u32,
}

/// Checks the installation `settings` describe.
pub async fn examine(settings: &Settings, scope: &Scope, now: Timestamp) -> Diagnosis {
    let mut diagnosis = Diagnosis::default();
    config::check(settings, &mut diagnosis);
    if scope.config_only {
        return diagnosis;
    }
    let held = database::check(settings, now, &mut diagnosis).await;
    keys::check(settings, held.as_ref(), &mut diagnosis);
    network::ports(settings, held.as_ref(), &mut diagnosis).await;
    network::public(settings, now, &mut diagnosis).await;
    backups::check(scope, held.as_ref(), now, &mut diagnosis);
    diagnosis
}

/// What the database says about the rest of the installation.
struct Held {
    org: acequia_core::OrgId,
    public_key: acequia_core::OrgPublicKey,
    integrations_check: Option<Vec<u8>>,
    /// Replicas serving now.
    replicas: usize,
}

/// `error` and its causes in one line.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}
