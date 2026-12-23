//! `acequia-coordinator`: the admin command line of the control plane.

mod cli;

use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let settings = cli.settings();
    let result = if cli.is_doctor() {
        // It reports a configuration nothing else runs with.
        block_on(cli.doctor(settings))
    } else {
        settings
            .and_then(|settings| {
                if cli.is_serve() {
                    return cli::Cli::serve(settings);
                }
                block_on(cli.run(settings))
            })
            .map(|()| ExitCode::SUCCESS)
    };
    result.unwrap_or_else(|error| {
        let mut message = error.to_string();
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            message.push_str(": ");
            message.push_str(&cause.to_string());
            source = cause.source();
        }
        eprintln!("error: {message}");
        ExitCode::FAILURE
    })
}

fn block_on<T>(work: impl Future<Output = Result<T, cli::CliError>>) -> Result<T, cli::CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(cli::CliError::Runtime)?
        .block_on(work)
}
