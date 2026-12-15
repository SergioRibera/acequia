//! Posture on Linux, read from the file system the service sees (a root
//! directory, `/` outside tests).
//!
//! - **Disk encrypted**: the block device under `/` (from
//!   `/proc/self/mountinfo`) or any device it is built on (LVM, RAID; the
//!   `slaves` of `/sys/class/block`) is a dm-crypt mapping (`dm/uuid`
//!   starting with `CRYPT-`: LUKS or plain). A root that is not a block
//!   device (ZFS, overlay, network) is unknown.
//! - **Firewall**: ufw enabled in `/etc/ufw/ufw.conf`, or an nftables
//!   `input` hook chain (`nft list ruleset`) or the iptables `INPUT` chain
//!   (`iptables -S INPUT`) dropping or rejecting traffic. Unknown when no
//!   tool answers.
//! - **OS up to date**: best effort per distribution, the package database
//!   changed within the window (dpkg, rpm, pacman, apk, the NixOS system
//!   profile). Unknown when none exists. It tells that packages were
//!   installed recently, not that every security update was.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// Nesting of block devices followed at most (dm on LVM on RAID on ...).
const MAX_DEPTH: usize = 8;
/// How long a firewall tool may take to answer.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest output read from a firewall tool.
const MAX_OUTPUT: usize = 4 << 20;

/// Package databases whose modification time tells when packages last
/// changed, per distribution family.
const PACKAGE_DATABASES: [&str; 7] = [
    "var/lib/dpkg/status",
    "var/lib/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "var/lib/rpm/Packages",
    "var/lib/pacman/local",
    "var/lib/apk/db/installed",
    "nix/var/nix/profiles/system",
];

/// The host's file system, rooted at `root`.
#[derive(Debug, Clone)]
pub(super) struct Host {
    root: PathBuf,
    /// Whether firewall tools may be run (only for the real root).
    commands: bool,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            commands: true,
        }
    }
}

impl Host {
    #[cfg(test)]
    fn at(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            commands: false,
        }
    }

    fn path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// Whether `/` lives on an encrypted block device.
    pub(super) fn disk_encrypted(&self) -> Option<bool> {
        let mountinfo = std::fs::read_to_string(self.path("proc/self/mountinfo")).ok()?;
        let root = RootMount::find(&mountinfo)?;
        let name = self.block_name(&root)?;
        Some(self.encrypted(&name, 0))
    }

    /// The `/sys/class/block` name of the root mount's device.
    fn block_name(&self, root: &RootMount) -> Option<String> {
        if root.major != 0 {
            let link = self.path(&format!("sys/dev/block/{}:{}", root.major, root.minor));
            if let Some(name) = std::fs::read_link(&link)
                .ok()
                .and_then(|target| file_name(&target))
            {
                return Some(name);
            }
        }
        // Btrfs and other file systems report an anonymous device number:
        // follow the mount source (`/dev/mapper/root` -> `/dev/dm-0`).
        let source = root.source.strip_prefix("/dev/")?;
        let resolved = std::fs::canonicalize(self.path(&format!("dev/{source}"))).ok()?;
        let name = file_name(&resolved)?;
        self.path(&format!("sys/class/block/{name}"))
            .exists()
            .then_some(name)
    }

    fn encrypted(&self, name: &str, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let device = self.path(&format!("sys/class/block/{name}"));
        if std::fs::read_to_string(device.join("dm/uuid"))
            .is_ok_and(|uuid| uuid.trim_start().starts_with("CRYPT-"))
        {
            return true;
        }
        let Ok(slaves) = std::fs::read_dir(device.join("slaves")) else {
            return false;
        };
        slaves
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .any(|slave| self.encrypted(&slave, depth + 1))
    }

    /// Whether a firewall filters inbound traffic.
    pub(super) fn firewall(&self) -> Option<bool> {
        if std::fs::read_to_string(self.path("etc/ufw/ufw.conf"))
            .is_ok_and(|conf| ufw_enabled(&conf))
        {
            return Some(true);
        }
        if !self.commands {
            return None;
        }
        let nft = run("nft", &["list", "ruleset"]).map(|out| nft_filters_input(&out));
        let iptables = run("iptables", &["-S", "INPUT"]).map(|out| iptables_filters_input(&out));
        match (nft, iptables) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (None, None) => None,
            _ => Some(false),
        }
    }

    /// Whether packages changed within `window` of `now`.
    pub(super) fn os_current(&self, now: SystemTime, window: Duration) -> Option<bool> {
        let changed = PACKAGE_DATABASES.iter().find_map(|database| {
            std::fs::symlink_metadata(self.path(database))
                .and_then(|meta| meta.modified())
                .ok()
        })?;
        Some(
            now.duration_since(changed)
                .map_or(true, |elapsed| elapsed <= window),
        )
    }
}

fn file_name(path: &Path) -> Option<String> {
    path.file_name()?.to_str().map(str::to_owned)
}

/// The mount of `/` in `/proc/self/mountinfo`.
#[derive(Debug, PartialEq, Eq)]
struct RootMount {
    major: u32,
    minor: u32,
    source: String,
}

impl RootMount {
    /// The last mount on `/` (later mounts hide earlier ones).
    fn find(mountinfo: &str) -> Option<Self> {
        mountinfo.lines().filter_map(Self::parse).next_back()
    }

    fn parse(line: &str) -> Option<Self> {
        let (fields, rest) = line.split_once(" - ")?;
        let mut fields = fields.split_whitespace();
        let device = fields.nth(2)?;
        if fields.nth(1)? != "/" {
            return None;
        }
        let (major, minor) = device.split_once(':')?;
        let source = rest.split_whitespace().nth(1)?.to_owned();
        Some(Self {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
            source,
        })
    }
}

fn ufw_enabled(conf: &str) -> bool {
    conf.lines().any(|line| {
        line.trim()
            .strip_prefix("ENABLED=")
            .is_some_and(|value| value.trim().trim_matches(['"', '\'']) == "yes")
    })
}

/// Whether an nftables chain on the `input` hook drops or rejects.
fn nft_filters_input(ruleset: &str) -> bool {
    let mut in_input = false;
    for line in ruleset.lines().map(str::trim) {
        if line.starts_with("chain ") {
            in_input = false;
        } else if line.starts_with("type filter hook input") {
            in_input = true;
            if line.contains("policy drop") {
                return true;
            }
        } else if in_input
            && line
                .split_whitespace()
                .any(|word| matches!(word, "drop" | "reject"))
        {
            return true;
        }
    }
    false
}

/// Whether the iptables `INPUT` chain drops or rejects.
fn iptables_filters_input(rules: &str) -> bool {
    rules.lines().map(str::trim).any(|line| {
        line == "-P INPUT DROP"
            || (line.starts_with("-A INPUT")
                && (line.contains("-j DROP") || line.contains("-j REJECT")))
    })
}

/// Runs a tool and returns its output when it succeeds within
/// [`COMMAND_TIMEOUT`] and writes at most [`MAX_OUTPUT`] bytes.
///
/// Its output is read on another thread while this one waits: a tool
/// writing more than the pipe buffer (64 KiB on Linux) blocks until
/// someone reads. The output is awaited within the same deadline: a
/// process the tool left behind may hold its stdout open past its exit,
/// and the reader is then abandoned (it ends when that process closes
/// the pipe) instead of blocking the probe.
fn run(program: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (read, output) = std::sync::mpsc::sync_channel(1);
    let reader = child.stdout.take().and_then(|stdout| {
        std::thread::Builder::new()
            .name("posture-probe".into())
            .spawn(move || {
                // The receiver is gone when the probe gave up waiting.
                let _ = read.send(read_capped(stdout));
            })
            .ok()
    });
    let Some(_reader) = reader else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) | Err(_) => return None,
            Ok(None) if started.elapsed() > COMMAND_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                tracing::debug!(program, "posture probe timed out");
                // The reader ends at end of file, now that the tool is
                // gone; nothing waits for it.
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let left = COMMAND_TIMEOUT.saturating_sub(started.elapsed());
    let output = match output.recv_timeout(left) {
        Ok(Some(output)) => output,
        Ok(None) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            tracing::debug!(program, "posture probe output unreadable or too large");
            return None;
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            tracing::debug!(program, "posture probe output still open after it exited");
            return None;
        }
    };
    String::from_utf8(output).ok()
}

/// Everything `stdout` yields until end of file, or `None` past
/// [`MAX_OUTPUT`] bytes (the rest is drained so the tool can finish).
fn read_capped(mut stdout: impl std::io::Read) -> Option<Vec<u8>> {
    use std::io::Read as _;

    let mut output = Vec::new();
    (&mut stdout)
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut output)
        .ok()?;
    if output.len() > MAX_OUTPUT {
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        return None;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn probes_with_output_beyond_the_pipe_buffer_finish() {
        let started = Instant::now();
        let output = run("sh", &["-c", "head -c 200000 /dev/zero"]).unwrap();
        assert_eq!(output.len(), 200_000);
        assert!(
            started.elapsed() < COMMAND_TIMEOUT,
            "{:?}",
            started.elapsed()
        );

        let started = Instant::now();
        let too_large = format!("head -c {} /dev/zero", MAX_OUTPUT + 1);
        assert_eq!(run("sh", &["-c", &too_large]), None);
        assert!(
            started.elapsed() < COMMAND_TIMEOUT,
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn probes_whose_output_outlives_them_end_on_time() {
        let started = Instant::now();
        // The tool exits at once; the process it leaves behind keeps its
        // stdout open well past the timeout.
        assert_eq!(run("sh", &["-c", "echo early; sleep 30 & exit 0"]), None);
        assert!(
            started.elapsed() < COMMAND_TIMEOUT + Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    fn write(root: &Path, path: &str, content: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn mountinfo(device: &str, source: &str) -> String {
        format!(
            "22 1 0:21 / /proc rw - proc proc rw\n\
             25 1 {device} / / rw,relatime shared:1 - ext4 {source} rw\n\
             30 25 0:25 / /tmp rw - tmpfs tmpfs rw\n"
        )
    }

    #[test]
    fn finds_the_root_mount() {
        assert_eq!(
            RootMount::find(&mountinfo("259:2", "/dev/nvme0n1p2")),
            Some(RootMount {
                major: 259,
                minor: 2,
                source: "/dev/nvme0n1p2".to_owned()
            })
        );
        assert_eq!(
            RootMount::find("22 1 0:21 / /proc rw - proc proc rw\n"),
            None
        );
    }

    #[test]
    fn luks_under_lvm_is_encrypted_and_a_bare_partition_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "proc/self/mountinfo",
            &mountinfo("254:1", "/dev/mapper/vg-root"),
        );
        // dm-1 (LVM) on dm-0 (LUKS) on nvme0n1p3.
        for name in ["dm-0", "dm-1", "nvme0n1p3"] {
            std::fs::create_dir_all(root.join(format!("sys/class/block/{name}/slaves"))).unwrap();
        }
        write(root, "sys/class/block/dm-1/dm/uuid", "LVM-abc\n");
        write(
            root,
            "sys/class/block/dm-0/dm/uuid",
            "CRYPT-LUKS2-0123-root\n",
        );
        std::fs::create_dir_all(root.join("sys/class/block/dm-1/slaves/dm-0")).unwrap();
        std::fs::create_dir_all(root.join("sys/class/block/dm-0/slaves/nvme0n1p3")).unwrap();
        std::fs::create_dir_all(root.join("sys/dev/block")).unwrap();
        symlink("../../class/block/dm-1", root.join("sys/dev/block/254:1")).unwrap();
        assert_eq!(Host::at(root).disk_encrypted(), Some(true));

        write(
            root,
            "proc/self/mountinfo",
            &mountinfo("259:3", "/dev/nvme0n1p3"),
        );
        symlink(
            "../../class/block/nvme0n1p3",
            root.join("sys/dev/block/259:3"),
        )
        .unwrap();
        assert_eq!(Host::at(root).disk_encrypted(), Some(false));
    }

    #[test]
    fn btrfs_roots_follow_the_mount_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "proc/self/mountinfo",
            &mountinfo("0:30", "/dev/mapper/cryptroot"),
        );
        std::fs::create_dir_all(root.join("sys/class/block/dm-0")).unwrap();
        write(
            root,
            "sys/class/block/dm-0/dm/uuid",
            "CRYPT-PLAIN-cryptroot",
        );
        write(root, "dev/dm-0", "");
        std::fs::create_dir_all(root.join("dev/mapper")).unwrap();
        symlink("../dm-0", root.join("dev/mapper/cryptroot")).unwrap();
        assert_eq!(Host::at(root).disk_encrypted(), Some(true));
    }

    #[test]
    fn roots_that_are_not_block_devices_are_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "proc/self/mountinfo",
            &mountinfo("0:30", "rpool/root"),
        );
        assert_eq!(Host::at(root).disk_encrypted(), None);
        assert_eq!(Host::at(&root.join("missing")).disk_encrypted(), None);
    }

    #[test]
    fn firewall_rules_are_read() {
        assert!(ufw_enabled("# comment\nENABLED=yes\nLOGLEVEL=low\n"));
        assert!(!ufw_enabled("ENABLED=no\n"));
        let nft = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tct state established accept\n\t\ttcp dport 22 drop\n\t}\n}\n";
        assert!(nft_filters_input(nft));
        let open = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n";
        assert!(!nft_filters_input(open));
        assert!(nft_filters_input(
            "chain input {\n type filter hook input priority 0; policy drop;\n}\n"
        ));
        assert!(iptables_filters_input("-P INPUT DROP\n"));
        assert!(iptables_filters_input(
            "-P INPUT ACCEPT\n-A INPUT -p tcp -j REJECT\n"
        ));
        assert!(!iptables_filters_input("-P INPUT ACCEPT\n"));

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Host::at(dir.path()).firewall(), None);
        write(dir.path(), "etc/ufw/ufw.conf", "ENABLED=yes\n");
        assert_eq!(Host::at(dir.path()).firewall(), Some(true));
    }

    #[test]
    fn os_current_reads_the_package_database() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::at(dir.path());
        let window = Duration::from_secs(30 * 86_400);
        assert_eq!(host.os_current(SystemTime::now(), window), None);
        write(dir.path(), "var/lib/dpkg/status", "Package: x\n");
        assert_eq!(host.os_current(SystemTime::now(), window), Some(true));
        let later = SystemTime::now() + Duration::from_secs(31 * 86_400);
        assert_eq!(host.os_current(later, window), Some(false));
    }
}
