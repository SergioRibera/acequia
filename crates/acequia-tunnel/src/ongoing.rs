//! What the ongoing notification of a phone's tunnel says
//! (design/android-background.md, section 1): the state of the node as a
//! title, a collapsed line and an expanded paragraph.
//!
//! [`OngoingTracker`] turns successive statuses into notices, remembering
//! when the shown state began and how long the coordinator has been gone,
//! and answers only when the text changed; the host decides how often it
//! asks (at most every two seconds, as Android rate-limits updates).

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use acequia_core::control::{Reauthentication, Suspension};
use acequia_i18n::{Lang, t};

use acequia_ipc::{ExitNodeInfo, ExitUse, LoginState, Networks, SessionState, Status, TunnelState};

/// What opens when the notification is tapped: the Red tab (or O6 while
/// waiting for approval, which the app shows on its own).
pub const OPEN_URI: &str = "acequia://network";
/// Name of the notification's channel in the system settings.
#[must_use]
pub fn channel_name() -> &'static str {
    t!("ongoing-vpn-status")
}
/// What a secure lock screen shows instead of the notification.
#[must_use]
pub fn public_text() -> &'static str {
    t!("ongoing-acequia-is-on")
}
/// Drawable of the status bar icon.
pub const SMALL_ICON: &str = "ic_stat_acequia";
/// Label of the button that turns the device off.
#[must_use]
pub fn stop_action() -> &'static str {
    t!("ongoing-disconnect")
}

/// File of the tunnel's state directory naming the language the app shows
/// (a BCP-47 tag): the tunnel runs in a process of its own and words its
/// notification the same way.
const LANGUAGE_FILE: &str = "language";

/// Records `lang` as the language of the notification; the app calls it
/// whenever the language it shows changes.
///
/// # Errors
///
/// When the file cannot be written.
pub fn save_language(state_dir: &Path, lang: Lang) -> std::io::Result<()> {
    std::fs::create_dir_all(state_dir)?;
    let path = state_dir.join(LANGUAGE_FILE);
    let temporary = path.with_extension("new");
    std::fs::write(&temporary, lang.tag())?;
    std::fs::rename(&temporary, &path)
}

/// The language the app last recorded in `state_dir`, if any.
#[must_use]
pub fn saved_language(state_dir: &Path) -> Option<Lang> {
    let tag = std::fs::read_to_string(state_dir.join(LANGUAGE_FILE)).ok()?;
    Lang::from_tag(tag.trim())
}

/// How long the coordinator may be gone, with the tunnel up, before the
/// notice says so instead of "reconnecting".
const UNREACHABLE_AFTER: Duration = Duration::from_secs(30);

/// Which state the notice shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OngoingState {
    /// Before the first session of this run.
    Connecting,
    /// Connected to the coordinator.
    Connected,
    /// The session was lost and is coming back.
    Reconnecting,
    /// The coordinator is gone for a while; the tunnel still carries
    /// traffic between devices.
    CoordinatorUnreachable,
    /// Registered, waiting for an administrator's approval.
    PendingApproval,
    /// Out of the network until its person signs in again (or an
    /// administrator renews it).
    SignIn,
    /// Out of the network while its person is suspended.
    Suspended,
    /// The session ended for good (revoked, refused) or the device is off.
    Stopped,
}

/// The notification's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OngoingNotice {
    /// The state shown.
    pub state: OngoingState,
    /// Title line.
    pub title: String,
    /// Collapsed line.
    pub text: String,
    /// Expanded paragraph, when it says more than the collapsed line.
    pub big_text: Option<String>,
    /// The network's label, shown next to the app name.
    pub network: Option<String>,
    /// When the shown state began (milliseconds since the Unix epoch).
    pub since_ms: u64,
    /// The organization keeps the connection on: the notification offers
    /// no "Desconectar".
    pub locked: bool,
}

/// Follows the node's status and builds the notice it shows.
#[derive(Debug, Default)]
pub struct OngoingTracker {
    connected_once: bool,
    lost_at: Option<Instant>,
    shown: Option<OngoingNotice>,
}

impl OngoingTracker {
    /// The notice for `status` at `now`, or `None` when the one shown last
    /// says the same.
    pub fn update(
        &mut self,
        status: &Status,
        networks: &Networks,
        exits: &[ExitNodeInfo],
        reauthentication: Reauthentication,
        suspension: Suspension,
        now: Instant,
    ) -> Option<OngoingNotice> {
        let state = match self.classify(status, now) {
            OngoingState::Connected if suspension.suspended => OngoingState::Suspended,
            OngoingState::Connected if reauthentication.expired => OngoingState::SignIn,
            state => state,
        };
        let network = network_label(status, networks);
        let (title, text, big_text) = if state == OngoingState::SignIn {
            expired_copy(network.as_deref(), reauthentication.sign_in)
        } else {
            copy(state, status, network.as_deref(), exits)
        };
        let since_ms = match &self.shown {
            Some(shown) if shown.state == state => shown.since_ms,
            _ => epoch_ms(),
        };
        let notice = OngoingNotice {
            state,
            title,
            text,
            big_text,
            network,
            since_ms,
            locked: status.locked,
        };
        if self.shown.as_ref() == Some(&notice) {
            return None;
        }
        self.shown = Some(notice.clone());
        Some(notice)
    }

    fn classify(&mut self, status: &Status, now: Instant) -> OngoingState {
        match &status.session {
            SessionState::Connected => {
                self.connected_once = true;
                self.lost_at = None;
                OngoingState::Connected
            }
            SessionState::PendingApproval => OngoingState::PendingApproval,
            SessionState::Stopped { .. } => OngoingState::Stopped,
            SessionState::Idle if !status.want_up => OngoingState::Stopped,
            SessionState::Idle | SessionState::Connecting | SessionState::Disconnected { .. } => {
                if !self.connected_once {
                    return OngoingState::Connecting;
                }
                let lost_at = *self.lost_at.get_or_insert(now);
                let tunnel_up = matches!(status.tunnel, TunnelState::Up { .. });
                if tunnel_up && now.saturating_duration_since(lost_at) >= UNREACHABLE_AFTER {
                    OngoingState::CoordinatorUnreachable
                } else {
                    OngoingState::Reconnecting
                }
            }
        }
    }
}

/// The active network's label, else the organization's domain.
fn network_label(status: &Status, networks: &Networks) -> Option<String> {
    let active = networks.active.and_then(|id| networks.get(id));
    if let Some(network) = active {
        return Some(network.label.as_str().to_owned());
    }
    match &status.login {
        LoginState::LoggedIn(device) => Some(device.domain.as_str().to_owned()),
        LoginState::LoggedOut | LoginState::Registering => None,
    }
}

/// Title, collapsed line and expanded paragraph of `state`.
fn copy(
    state: OngoingState,
    status: &Status,
    network: Option<&str>,
    exits: &[ExitNodeInfo],
) -> (String, String, Option<String>) {
    let net = network.unwrap_or(t!("ongoing-your-network"));
    let device = match &status.login {
        LoginState::LoggedIn(device) => Some(device),
        LoginState::LoggedOut | LoginState::Registering => None,
    };
    match state {
        OngoingState::Connecting => (
            t!("ongoing-connecting-to", net = net),
            t!("ongoing-one-moment").to_owned(),
            None,
        ),
        OngoingState::Connected => {
            let online = status.netmap.map_or(0, |netmap| netmap.online);
            let text = online_line(online);
            let exit = match &status.exit.using {
                ExitUse::Active { exit } => exits
                    .iter()
                    .find(|node| node.id == *exit)
                    .map(|node| node.name.as_str().to_owned()),
                ExitUse::Direct | ExitUse::Unavailable { .. } => None,
            };
            let big = match (exit, device) {
                (Some(exit), _) => {
                    t!(
                        "ongoing-your-internet-traffic-goes-out-through",
                        text = text,
                        exit = exit
                    )
                }
                (None, Some(device)) => {
                    if let Some(ipv4) = device.ipv4 {
                        t!(
                            "ongoing-this-device-is",
                            text = text,
                            device = device.name.as_str(),
                            ipv4 = ipv4
                        )
                    } else {
                        t!(
                            "ongoing-this-device-is-2",
                            text = text,
                            device = device.name.as_str()
                        )
                    }
                }
                (None, None) => format!("{text}."),
            };
            (t!("ongoing-connected-to", net = net), text, Some(big))
        }
        OngoingState::Reconnecting => (
            t!("ongoing-reconnecting-to", net = net),
            t!("ongoing-trying-again").to_owned(),
            Some(t!("ongoing-phone-s-network-changed-or-dropped").to_owned()),
        ),
        OngoingState::CoordinatorUnreachable => (
            t!("ongoing-coordinator-offline", net = net),
            t!("ongoing-your-devices-are-still-connected").to_owned(),
            Some(t!("ongoing-your-devices-are-still-connected-to").to_owned()),
        ),
        OngoingState::PendingApproval => {
            let code = device.map(|device| approval_code(device.ipv6));
            match code {
                Some(code) => (
                    t!("ongoing-waiting-for-approval-in", net = net),
                    t!("ongoing-code", code = code),
                    Some(t!(
                        "ongoing-administrator-of-has-to-approve-this",
                        net = net,
                        code = code
                    )),
                ),
                None => (
                    t!("ongoing-waiting-for-approval-in", net = net),
                    t!("ongoing-administrator-has-to-approve-this-device").to_owned(),
                    None,
                ),
            }
        }
        OngoingState::SignIn => expired_copy(network, true),
        OngoingState::Suspended => (
            t!("ongoing-access-to-suspended", net = net),
            t!("ongoing-an-administrator-has-to-restore-it").to_owned(),
            None,
        ),
        OngoingState::Stopped => (
            t!("ongoing-no-connection-to", net = net),
            t!("ongoing-open-acequia-to-see-what-happened").to_owned(),
            None,
        ),
    }
}

/// What a device waiting for its person's proof says.
fn expired_copy(network: Option<&str>, sign_in: bool) -> (String, String, Option<String>) {
    let net = network.unwrap_or(t!("ongoing-your-network"));
    let text = if sign_in {
        t!("ongoing-sign-in-again-to-return")
    } else {
        t!("ongoing-an-administrator-has-to-renew-it")
    };
    (
        t!("ongoing-access-to-expired", net = net),
        text.to_owned(),
        None,
    )
}

/// "3 dispositivos en línea".
fn online_line(online: u32) -> String {
    match online {
        0 => t!("ongoing-no-other-device-online").to_owned(),
        1 => t!("ongoing-1-device-online").to_owned(),
        n => t!("ongoing-devices-online", n = n),
    }
}

/// The code a waiting device shows and the admin compares before
/// approving it: the last 32 bits of its overlay address.
#[must_use]
pub fn approval_code(address: std::net::Ipv6Addr) -> String {
    let segments = address.segments();
    format!("{:04X} {:04X}", segments[6], segments[7])
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use acequia_core::{DeviceId, DeviceName, LocalId, OrgDomain, OrgId, OutboundMode};
    use acequia_ipc::{NetmapInfo, SelfDevice};

    use super::*;

    /// The board's copy is Spanish.
    fn spanish() {
        acequia_i18n::set_thread_language(Some(Lang::Es));
    }

    fn device() -> SelfDevice {
        SelfDevice {
            id: DeviceId::new(OrgId::from([1; 32]), LocalId::from([2; 16])),
            name: DeviceName::try_from("pixel-ana").unwrap(),
            domain: OrgDomain::try_from("acme.example").unwrap(),
            ipv6: "fd00::4f2a:9c10".parse::<Ipv6Addr>().unwrap(),
            ipv4: Some(Ipv4Addr::new(100, 64, 3, 7)),
            coordinator: SocketAddr::from(([192, 0, 2, 1], 7447)),
        }
    }

    fn status(session: SessionState, online: u32) -> Status {
        let mut status = Status::unregistered("0.1.0");
        status.login = LoginState::LoggedIn(Box::new(device()));
        status.want_up = true;
        status.session = session;
        status.tunnel = TunnelState::Up {
            interface: "tun0".to_owned(),
        };
        status.netmap = Some(NetmapInfo {
            version: 1,
            peers: 5,
            on_demand: 0,
            online,
            rules: 1,
            outbound: OutboundMode::Ahead,
        });
        status
    }

    #[test]
    fn connected_names_the_count_and_the_device() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let now = Instant::now();
        let notice = tracker
            .update(
                &status(SessionState::Connected, 3),
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                now,
            )
            .unwrap();
        assert_eq!(notice.state, OngoingState::Connected);
        assert_eq!(notice.title, "Conectado a acme.example");
        assert_eq!(notice.text, "3 dispositivos en línea");
        assert_eq!(
            notice.big_text.as_deref(),
            Some("3 dispositivos en línea. Este equipo es pixel-ana, 100.64.3.7.")
        );
        let one = tracker
            .update(
                &status(SessionState::Connected, 1),
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                now,
            )
            .unwrap();
        assert_eq!(one.text, "1 dispositivo en línea");
        assert_eq!(one.since_ms, notice.since_ms, "same state keeps its start");
        let none = tracker
            .update(
                &status(SessionState::Connected, 0),
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                now,
            )
            .unwrap();
        assert_eq!(none.text, "Ningún otro dispositivo en línea");
    }

    #[test]
    fn unchanged_text_is_not_shown_again() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let now = Instant::now();
        let connected = status(SessionState::Connected, 2);
        assert!(
            tracker
                .update(
                    &connected,
                    &Networks::default(),
                    &[],
                    Reauthentication::default(),
                    Suspension::default(),
                    now
                )
                .is_some()
        );
        assert!(
            tracker
                .update(
                    &connected,
                    &Networks::default(),
                    &[],
                    Reauthentication::default(),
                    Suspension::default(),
                    now
                )
                .is_none()
        );
    }

    #[test]
    fn a_lost_session_reconnects_then_reports_the_coordinator_gone() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let start = Instant::now();
        let first = tracker
            .update(
                &status(SessionState::Connecting, 0),
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                start,
            )
            .unwrap();
        assert_eq!(first.state, OngoingState::Connecting);
        tracker.update(
            &status(SessionState::Connected, 2),
            &Networks::default(),
            &[],
            Reauthentication::default(),
            Suspension::default(),
            start,
        );
        let lost = status(
            SessionState::Disconnected {
                reason: "timeout".to_owned(),
            },
            2,
        );
        let reconnecting = tracker
            .update(
                &lost,
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                start,
            )
            .unwrap();
        assert_eq!(reconnecting.state, OngoingState::Reconnecting);
        assert_eq!(reconnecting.title, "Reconectando a acme.example");
        assert_eq!(reconnecting.text, "Probando de nuevo");
        let later = start + UNREACHABLE_AFTER;
        let gone = tracker
            .update(
                &lost,
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                later,
            )
            .unwrap();
        assert_eq!(gone.state, OngoingState::CoordinatorUnreachable);
        assert_eq!(gone.title, "acme.example: coordinador sin conexión");
        assert_eq!(gone.text, "Tus dispositivos siguen conectados");
    }

    #[test]
    fn waiting_for_approval_shows_the_code() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let notice = tracker
            .update(
                &status(SessionState::PendingApproval, 0),
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(notice.title, "Esperando aprobación en acme.example");
        assert_eq!(notice.text, "Código 4F2A 9C10");
    }

    #[test]
    fn an_expired_device_asks_for_its_person() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let connected = status(SessionState::Connected, 0);
        let mut expired = Reauthentication {
            due: Some(1),
            expired: true,
            sign_in: true,
        };
        let networks = Networks::default();
        let notice = tracker
            .update(
                &connected,
                &networks,
                &[],
                expired,
                Suspension::default(),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(notice.state, OngoingState::SignIn);
        assert_eq!(notice.title, "Venció el acceso a acme.example");
        assert_eq!(notice.text, "Volvé a iniciar sesión para volver a la red");
        expired.sign_in = false;
        let notice = tracker
            .update(
                &connected,
                &networks,
                &[],
                expired,
                Suspension::default(),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(notice.text, "Un administrador tiene que renovarlo");
    }

    #[test]
    fn a_suspended_person_reads_who_restores_their_access() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let connected = status(SessionState::Connected, 0);
        let networks = Networks::default();
        let mut tell = |suspended| {
            tracker
                .update(
                    &connected,
                    &networks,
                    &[],
                    Reauthentication::default(),
                    Suspension { suspended },
                    Instant::now(),
                )
                .unwrap()
        };
        let notice = tell(true);
        assert_eq!(notice.state, OngoingState::Suspended);
        assert_eq!(notice.title, "Acceso a acme.example suspendido");
        assert_eq!(notice.text, "Un administrador tiene que restaurarlo");
        assert_eq!(tell(false).state, OngoingState::Connected);
    }

    #[test]
    fn an_exit_node_in_use_is_named() {
        spanish();
        let mut tracker = OngoingTracker::default();
        let exit = DeviceId::new(OrgId::from([1; 32]), LocalId::from([9; 16]));
        let mut connected = status(SessionState::Connected, 4);
        connected.exit.using = ExitUse::Active { exit };
        let exits = [ExitNodeInfo {
            id: exit,
            name: DeviceName::try_from("madrid-1").unwrap(),
            online: true,
            selected: true,
        }];
        let notice = tracker
            .update(
                &connected,
                &Networks::default(),
                &exits,
                Reauthentication::default(),
                Suspension::default(),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(
            notice.big_text.as_deref(),
            Some("4 dispositivos en línea. Tu tráfico de internet sale por madrid-1.")
        );
    }

    #[test]
    fn the_notice_follows_the_language_and_counts_devices_in_english() {
        acequia_i18n::set_thread_language(Some(Lang::En));
        let mut tracker = OngoingTracker::default();
        let notice = tracker
            .update(
                &status(SessionState::Connected, 1),
                &Networks::default(),
                &[],
                Reauthentication::default(),
                Suspension::default(),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(notice.title, "Connected to acme.example");
        assert_eq!(notice.text, "1 device online");
        assert_eq!(channel_name(), "VPN status");
    }

    #[test]
    fn the_language_is_kept_in_the_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(saved_language(dir.path()), None);
        save_language(dir.path(), Lang::Es).unwrap();
        assert_eq!(saved_language(dir.path()), Some(Lang::Es));
        save_language(dir.path(), Lang::En).unwrap();
        assert_eq!(saved_language(dir.path()), Some(Lang::En));
    }
}
