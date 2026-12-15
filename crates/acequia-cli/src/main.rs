//! `acequia-cli`: drives the acequia client service over IPC.

use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    let cli = acequia_cli::Cli::parse();
    let mut out = std::io::stdout().lock();
    match acequia_cli::run(cli, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut message = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                message.push_str(": ");
                message.push_str(&cause.to_string());
                source = cause.source();
            }
            eprintln!("acequia-cli: {message}");
            ExitCode::FAILURE
        }
    }
}
