//! `export` and `user export`: what the coordinator holds, as JSON.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::CliError;

/// Writes `document` to `out`, readable by its owner only and never over an
/// existing file, or to standard output.
pub(super) fn write(document: &impl Serialize, out: Option<&Path>) -> Result<(), CliError> {
    let mut text = serde_json::to_vec_pretty(document).map_err(CliError::ExportJson)?;
    text.push(b'\n');
    let failed = |path: &Path| {
        let path: PathBuf = path.to_owned();
        move |source| CliError::ExportFile { path, source }
    };
    let Some(path) = out else {
        return std::io::stdout()
            .lock()
            .write_all(&text)
            .map_err(failed(Path::new("standard output")));
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(failed(path))?;
    file.write_all(&text).map_err(failed(path))?;
    file.sync_all().map_err(failed(path))?;
    eprintln!("written to {}", path.display());
    Ok(())
}
