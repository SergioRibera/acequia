//! Crash capture: a panic hook that writes a [`CrashReport`] file before
//! the process goes on to abort or unwind, and the reading of those files
//! into the next diagnostics report.
//!
//! Each crash is one text file `crash-<millis>-<component>.txt` in a
//! directory of the process's own (the service's state directory, the
//! phone tunnel's and the app's data directories); only the newest
//! [`MAX_CRASHES`] are kept. Files start with `acequia-crash v1`.

use std::backtrace::Backtrace;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::CrashReport;

/// Crash files kept per directory.
pub const MAX_CRASHES: usize = 5;
/// Longest backtrace kept, in bytes.
pub const MAX_BACKTRACE: usize = 16 * 1024;
/// Longest message kept, in bytes.
pub const MAX_MESSAGE: usize = 4 * 1024;

const MAGIC: &str = "acequia-crash v1";
const PREFIX: &str = "crash-";

/// Where crashes of one component go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashDir {
    dir: PathBuf,
    component: String,
    version: String,
}

impl CrashDir {
    /// Crashes of `component` at `version`, written into `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, component: &str, version: &str) -> Self {
        Self {
            dir: dir.into(),
            component: component.to_owned(),
            version: version.to_owned(),
        }
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Installs a panic hook that records every panic here, then runs the
    /// hook installed before (the default one prints the panic).
    pub fn install(self) {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let report = self.report(info);
            // Nothing to report to: the hook runs inside a panic.
            let _ = self.write(&report);
            previous(info);
        }));
    }

    /// The report of the panic `info` describes, now.
    #[must_use]
    pub fn report(&self, info: &PanicHookInfo<'_>) -> CrashReport {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-text panic payload".to_owned());
        CrashReport {
            component: self.component.clone(),
            version: self.version.clone(),
            time: now(),
            thread: std::thread::current().name().map(str::to_owned),
            location: info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column())),
            message: cut(message, MAX_MESSAGE),
            backtrace: cut(Backtrace::force_capture().to_string(), MAX_BACKTRACE),
        }
    }

    /// Writes `report` and drops the oldest files past [`MAX_CRASHES`].
    ///
    /// # Errors
    ///
    /// When the directory cannot be created or the file written.
    pub fn write(&self, report: &CrashReport) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.dir)?;
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let name = format!("{PREFIX}{millis:016}-{}.txt", sanitize(&report.component));
        let path = self.dir.join(name);
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, encode(report))?;
        fs::rename(&temporary, &path)?;
        prune(&self.dir, MAX_CRASHES);
        Ok(path)
    }
}

/// The crash reports in `dir`, newest first (files that do not read as
/// one are skipped).
#[must_use]
pub fn read(dir: &Path) -> Vec<CrashReport> {
    let mut files = crash_files(dir);
    files.sort_unstable_by(|a, b| b.cmp(a));
    files
        .iter()
        .take(MAX_CRASHES)
        .filter_map(|path| fs::read_to_string(path).ok())
        .filter_map(|text| decode(&text))
        .collect()
}

fn crash_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "txt")
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(PREFIX))
        })
        .collect()
}

fn prune(dir: &Path, keep: usize) {
    let mut files = crash_files(dir);
    files.sort_unstable();
    let excess = files.len().saturating_sub(keep);
    for old in files.iter().take(excess) {
        let _ = fs::remove_file(old);
    }
}

fn encode(report: &CrashReport) -> String {
    let mut text = format!(
        "{MAGIC}\ncomponent: {}\nversion: {}\ntime: {}\n",
        one_line(&report.component),
        one_line(&report.version),
        report.time
    );
    // Writing to a `String` cannot fail.
    if let Some(thread) = &report.thread {
        let _ = writeln!(text, "thread: {}", one_line(thread));
    }
    if let Some(location) = &report.location {
        let _ = writeln!(text, "location: {}", one_line(location));
    }
    let _ = writeln!(text, "message: {}", escape(&report.message));
    text.push_str("backtrace:\n");
    text.push_str(&report.backtrace);
    text
}

fn decode(text: &str) -> Option<CrashReport> {
    let mut lines = text.split_inclusive('\n');
    if lines.next()?.trim_end() != MAGIC {
        return None;
    }
    let mut report = CrashReport {
        component: String::new(),
        version: String::new(),
        time: 0,
        thread: None,
        location: None,
        message: String::new(),
        backtrace: String::new(),
    };
    for line in lines.by_ref() {
        let line = line.trim_end_matches('\n');
        if line == "backtrace:" {
            break;
        }
        let (key, value) = line.split_once(": ")?;
        match key {
            "component" => value.clone_into(&mut report.component),
            "version" => value.clone_into(&mut report.version),
            "time" => report.time = value.parse().ok()?,
            "thread" => report.thread = Some(value.to_owned()),
            "location" => report.location = Some(value.to_owned()),
            "message" => report.message = unescape(value),
            // Keys of a newer writer.
            _ => {}
        }
    }
    report.backtrace = cut(lines.collect(), MAX_BACKTRACE);
    Some(report)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn one_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn sanitize(component: &str) -> String {
    component
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: u64) -> CrashReport {
        CrashReport {
            component: "acequia-service".to_owned(),
            version: "1.0.0".to_owned(),
            time: n,
            thread: Some("main".to_owned()),
            location: Some("src/x.rs:1:2".to_owned()),
            message: format!("boom {n}\nsecond line \\ end"),
            backtrace: "   0: frame\n   1: other\n".to_owned(),
        }
    }

    #[test]
    fn reports_round_trip_and_only_the_newest_are_kept() {
        let dir = std::env::temp_dir().join(format!("acequia-crash-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let crashes = CrashDir::new(&dir, "acequia-service", "1.0.0");
        for n in 0..7 {
            crashes.write(&sample(n)).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let read = read(&dir);
        assert_eq!(read.len(), MAX_CRASHES);
        assert_eq!(read[0], sample(6));
        assert_eq!(read[4], sample(2));
        assert_eq!(crash_files(&dir).len(), MAX_CRASHES);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn other_files_are_ignored() {
        assert_eq!(decode("something else\n"), None);
        assert_eq!(read(Path::new("/nonexistent/acequia")), Vec::new());
    }
}
