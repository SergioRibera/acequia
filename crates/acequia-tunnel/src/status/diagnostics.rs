//! The diagnostics report built from the read model
//! ([`acequia_ipc::Request::Diagnostics`]).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use acequia_ipc::diagnostics::{
    BuildInfo, CrashReport, Diagnostics, DiagnosticsRequest, DnsSummary, MAX_ERROR_LINES,
    MAX_NAMED_PEERS, NamedPeer, PeerSummary, PlatformInfo, ProcessExit, Redactor, StateSummary,
};
use acequia_ipc::{BlocklistStatus, LoginState, MAX_LOG_LINES, PathCounts};

use super::{Shared, read};

/// What the host adds to a report: what it is, where it runs, and the
/// crashes and process exits it found.
#[derive(Debug, Clone)]
pub struct HostReport {
    /// The program answering.
    pub build: BuildInfo,
    /// The platform.
    pub platform: PlatformInfo,
    /// Crash reports, newest first, not yet redacted.
    pub crashes: Vec<CrashReport>,
    /// Earlier process exits, newest first, not yet redacted.
    pub exits: Vec<ProcessExit>,
}

impl Shared {
    /// The redactor of this node's names: hides nothing but addresses,
    /// secrets and links when `include_names`, else also every name the
    /// node knows (this device, its networks, peers, owners and groups).
    #[must_use]
    pub fn redactor(&self, include_names: bool) -> Redactor {
        if include_names {
            return Redactor::default();
        }
        let mut names: Vec<String> = Vec::new();
        {
            let core = read(&self.core);
            if let LoginState::LoggedIn(device) = &core.login {
                names.push(device.name.to_string());
                names.push(device.domain.to_string());
            }
            if let Some(domain) = &core.dns.domain {
                names.push(domain.to_string());
            }
            for network in &core.networks.networks {
                names.push(network.label.to_string());
                names.push(network.domain.to_string());
                names.push(network.device_name.to_string());
                names.extend(network.org_name.as_ref().map(ToString::to_string));
                names.extend(network.account.clone());
            }
        }
        let list = Arc::clone(&read(&self.peers));
        for peer in &list.peers {
            names.push(peer.name.to_string());
            names.extend(peer.fqdn.clone());
            names.extend(peer.owner.clone());
            names.extend(peer.groups.iter().cloned());
        }
        Redactor::hiding(names)
    }

    /// The diagnostics report `request` asks for, with what `host` adds.
    #[must_use]
    pub fn diagnostics(&self, request: DiagnosticsRequest, host: HostReport) -> Diagnostics {
        let names = request.include_names;
        let redactor = self.redactor(names);
        let status = self.status();
        let dns = self.dns();
        let metrics = self.metrics();
        let (device, domain) = match &status.login {
            LoginState::LoggedIn(device) if names => (
                Some(device.name.to_string()),
                Some(device.domain.to_string()),
            ),
            _ => (None, None),
        };
        let networks = read(&self.core).networks.networks.len();
        let state = StateSummary {
            registered: matches!(status.login, LoginState::LoggedIn(_)),
            device,
            domain,
            want_up: status.want_up,
            session: status.session.redacted(&redactor),
            tunnel: status.tunnel.redacted(&redactor),
            netmap: status.netmap,
            networks: u32::try_from(networks).unwrap_or(u32::MAX),
            switching: status.switch.is_some(),
            locked: status.locked,
            accept_dns: status.preferences.accept_dns,
            operator: status.operator.is_some(),
            exit: status.exit.redacted(&redactor),
            last_error: redactor.scrub_opt(status.last_error.as_deref()),
            join_error: status
                .join_error
                .as_ref()
                .map(|error| redactor.scrub(&error.to_string())),
            enroll_error: status
                .enroll_error
                .as_ref()
                .map(|error| redactor.scrub(&error.to_string())),
            traffic: status.traffic,
        };
        let dns = DnsSummary {
            stub: dns.stub.is_some(),
            system: dns.system.redacted(&redactor),
            names: dns.names,
            upstreams: u32::try_from(dns.upstreams.len()).unwrap_or(u32::MAX),
            blocklists: dns
                .blocklists
                .iter()
                .map(|list| BlocklistStatus {
                    origin: list.origin.clone(),
                    loaded: list.loaded,
                    rules: list.rules,
                    error: redactor.scrub_opt(list.error.as_deref()),
                })
                .collect(),
            stats: dns.stats,
        };
        let peers = self.peer_summary(names, metrics.map(|m| m.paths));
        let lines = request.log_lines.min(MAX_LOG_LINES);
        let logs: Vec<String> = self
            .logs
            .tail(usize::from(lines))
            .iter()
            .map(|line| redactor.scrub(line))
            .collect();
        let mut errors: Vec<String> = self
            .logs
            .tail(self.logs.capacity())
            .iter()
            .filter(|line| Diagnostics::is_error_line(line))
            .map(|line| redactor.scrub(line))
            .collect();
        let excess = errors.len().saturating_sub(MAX_ERROR_LINES);
        errors.drain(..excess);
        Diagnostics {
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            build: host.build,
            platform: host.platform,
            names_included: names,
            state,
            dns,
            metrics,
            peers,
            logs,
            errors,
            crashes: host
                .crashes
                .iter()
                .map(|crash| crash.redacted(&redactor))
                .collect(),
            exits: host
                .exits
                .into_iter()
                .map(|exit| ProcessExit {
                    description: redactor.scrub_opt(exit.description.as_deref()),
                    ..exit
                })
                .collect(),
        }
    }

    fn peer_summary(&self, include_names: bool, paths: Option<PathCounts>) -> PeerSummary {
        let list = Arc::clone(&read(&self.peers));
        let online = read(&self.online);
        let probe = read(&self.probe).clone();
        let named = if include_names {
            list.peers
                .iter()
                .take(MAX_NAMED_PEERS)
                .map(|peer| {
                    let path = probe
                        .as_ref()
                        .map(|probe| probe.path(peer.id))
                        .unwrap_or_default();
                    NamedPeer {
                        name: peer.name.to_string(),
                        online: online.contains(&peer.id),
                        on_demand: peer.on_demand,
                        path: path.path,
                        rtt: path.rtt,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        let total = u32::try_from(list.peers.len()).unwrap_or(u32::MAX);
        PeerSummary {
            total,
            online: u32::try_from(online.len()).unwrap_or(u32::MAX),
            on_demand: list.on_demand,
            // Tunnel down: no session to any peer.
            paths: paths.unwrap_or(PathCounts {
                none: total,
                ..PathCounts::default()
            }),
            named,
        }
    }
}
