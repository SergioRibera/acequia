//! Destructive commands show what they would do and change nothing until
//! the operator says so.

use std::io::{IsTerminal as _, Write as _};

use super::CliError;

/// Returns once the operator agreed to `action`: with `--yes` (`yes`), or
/// by typing `yes` on a terminal.
///
/// # Errors
///
/// [`CliError::Unconfirmed`] when they did not, or nobody can be asked.
pub(super) fn confirm(yes: bool, action: &str) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    let input = std::io::stdin();
    if !input.is_terminal() {
        return Err(CliError::Unconfirmed);
    }
    eprint!("{action}? Type `yes` to go on: ");
    let mut answer = String::new();
    std::io::stderr()
        .flush()
        .and_then(|()| input.read_line(&mut answer))
        .map_err(|_| CliError::Unconfirmed)?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err(CliError::Unconfirmed)
    }
}
