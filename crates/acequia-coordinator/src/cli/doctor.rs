//! `doctor`: checking the installation.

use std::path::PathBuf;
use std::process::ExitCode;

use acequia_coordinator::config::Settings;
use acequia_coordinator::doctor::{Diagnosis, Scope, Severity, examine};
use acequia_coordinator::model::{Clock as _, SystemClock};
use clap::Args;

use super::CliError;

/// What `doctor` exits with when there are warnings and no error: 1 is any
/// command's failure, 2 a wrong command line.
const WARNINGS: u8 = 3;

/// What to check.
#[derive(Clone, Debug, Args)]
pub(super) struct Doctor {
    /// Only check the values of the configuration: no file, database or
    /// network.
    #[arg(long, conflicts_with_all = ["backups", "backup_max_age"])]
    config_only: bool,
    /// The directory your backups are in, to check how old the newest is.
    #[arg(long, value_name = "DIR")]
    backups: Option<PathBuf>,
    /// Days after which the newest backup is too old.
    #[arg(long, value_name = "DAYS", default_value_t = 7)]
    backup_max_age: u32,
}

impl Doctor {
    /// Checks everything and prints it, a rejected configuration included.
    pub(super) async fn run(
        self,
        settings: Result<Settings, CliError>,
    ) -> Result<ExitCode, CliError> {
        let diagnosis = match settings {
            Ok(settings) => {
                let scope = Scope {
                    config_only: self.config_only,
                    backups: self.backups,
                    backup_max_age_days: self.backup_max_age,
                };
                Box::pin(examine(&settings, &scope, SystemClock.now())).await
            }
            Err(CliError::Config(error)) => Diagnosis::of_rejected_config(&error),
            Err(error) => return Err(error),
        };
        print(&diagnosis);
        Ok(match diagnosis.worst() {
            Severity::Ok | Severity::Skipped => ExitCode::SUCCESS,
            Severity::Warning => ExitCode::from(WARNINGS),
            Severity::Error => ExitCode::FAILURE,
        })
    }
}

fn print(diagnosis: &Diagnosis) {
    for finding in diagnosis.findings() {
        println!("{:<8} {}: {}", finding.severity, finding.area, finding.what);
        if let Some(remedy) = &finding.remedy {
            println!("         -> {remedy}");
        }
    }
    println!(
        "\n{} error(s), {} warning(s)",
        diagnosis.count(Severity::Error),
        diagnosis.count(Severity::Warning)
    );
}
