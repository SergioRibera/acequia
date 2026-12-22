//! What the process itself costs, read from `/proc` on Linux (the
//! coordinator's 1.0 platform); elsewhere the values are absent.

/// Resource use of this process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessStats {
    /// Resident memory in bytes.
    pub resident_bytes: Option<u64>,
    /// Open file descriptors (sockets and database files included).
    pub open_fds: Option<u64>,
    /// Threads.
    pub threads: Option<u64>,
}

impl ProcessStats {
    /// Reads them now.
    #[must_use]
    pub fn read() -> Self {
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let field = |name: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|value| value.parse::<u64>().ok())
            };
            Self {
                resident_bytes: field("VmRSS:").map(|kib| kib * 1024),
                open_fds: std::fs::read_dir("/proc/self/fd")
                    .ok()
                    .map(|entries| entries.count() as u64),
                threads: field("Threads:"),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::default()
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::ProcessStats;

    #[test]
    fn linux_reports_memory_descriptors_and_threads() {
        let stats = ProcessStats::read();
        assert!(stats.resident_bytes.is_some_and(|bytes| bytes > 0));
        assert!(stats.open_fds.is_some_and(|fds| fds > 0));
        assert!(stats.threads.is_some_and(|threads| threads > 0));
    }
}
