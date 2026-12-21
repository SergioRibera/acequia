//! What the ongoing notification of a phone's tunnel says
//! (design/android-background.md, section 1): the state of the node as a
//! title, a collapsed line and an expanded paragraph.
//!
//! [`OngoingTracker`] turns successive statuses into notices, remembering
//! when the shown state began and how long the coordinator has been gone,
//! and answers only when the text changed; the host decides how often it
//! asks (at most every two seconds, as Android rate-limits updates).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use acequia_ipc::{ExitNodeInfo, ExitUse, LoginState, Networks, SessionState, Status, TunnelState};

/// What opens when the notification is tapped: the Red tab (or O6 while
/// waiting for approval, which the app shows on its own).
pub const OPEN_URI: &str = "acequia://network";
/// Name of the notification's channel in the system settings.
pub const CHANNEL_NAME: &str = "Estado de la VPN";
/// What a secure lock screen shows instead of the notification.
pub const PUBLIC_TEXT: &str = "acequia está activa";
/// Drawable of the status bar icon.
pub const SMALL_ICON: &str = "ic_stat_acequia";
/// Label of the button that turns the device off.
pub const STOP_ACTION: &str = "Desconectar";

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
        now: Instant,
    ) -> Option<OngoingNotice> {
        let state = self.classify(status, now);
        let network = network_label(status, networks);
        let (title, text, big_text) = copy(state, status, network.as_deref(), exits);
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
    let net = network.unwrap_or("tu red");
    let device = match &status.login {
        LoginState::LoggedIn(device) => Some(device),
        LoginState::LoggedOut | LoginState::Registering => None,
    };
    match state {
        OngoingState::Connecting => (format!("Conectando a {net}"), "Un momento".to_owned(), None),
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
                    format!("{text}. Tu tráfico de internet sale por {exit}.")
                }
                (None, Some(device)) => match device.ipv4 {
                    Some(ipv4) => {
                        format!("{text}. Este equipo es {}, {ipv4}.", device.name.as_str())
                    }
                    None => format!("{text}. Este equipo es {}.", device.name.as_str()),
                },
                (None, None) => format!("{text}."),
            };
            (format!("Conectado a {net}"), text, Some(big))
        }
        OngoingState::Reconnecting => (
            format!("Reconectando a {net}"),
            "Probando de nuevo".to_owned(),
            Some(
                "La red del teléfono cambió o se cortó. Las conexiones vuelven solas; no hace \
                 falta hacer nada."
                    .to_owned(),
            ),
        ),
        OngoingState::CoordinatorUnreachable => (
            format!("{net}: coordinador sin conexión"),
            "Tus dispositivos siguen conectados".to_owned(),
            Some(
                "Tus dispositivos siguen conectados entre sí. Los cambios de la red llegan \
                 cuando el coordinador vuelva."
                    .to_owned(),
            ),
        ),
        OngoingState::PendingApproval => {
            let code = device.map(|device| approval_code(device.ipv6));
            match code {
                Some(code) => (
                    format!("Esperando aprobación en {net}"),
                    format!("Código {code}"),
                    Some(format!(
                        "Un administrador de {net} tiene que aprobar este dispositivo. Dale \
                         este código: {code}."
                    )),
                ),
                None => (
                    format!("Esperando aprobación en {net}"),
                    "Un administrador tiene que aprobar este dispositivo".to_owned(),
                    None,
                ),
            }
        }
        OngoingState::Stopped => (
            format!("Sin conexión con {net}"),
            "Abrí acequia para ver qué pasó".to_owned(),
            None,
        ),
    }
}

/// "3 dispositivos en línea".
fn online_line(online: u32) -> String {
    match online {
        0 => "Ningún otro dispositivo en línea".to_owned(),
        1 => "1 dispositivo en línea".to_owned(),
        n => format!("{n} dispositivos en línea"),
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
        let mut tracker = OngoingTracker::default();
        let now = Instant::now();
        let notice = tracker
            .update(
                &status(SessionState::Connected, 3),
                &Networks::default(),
                &[],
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
                now,
            )
            .unwrap();
        assert_eq!(none.text, "Ningún otro dispositivo en línea");
    }

    #[test]
    fn unchanged_text_is_not_shown_again() {
        let mut tracker = OngoingTracker::default();
        let now = Instant::now();
        let connected = status(SessionState::Connected, 2);
        assert!(
            tracker
                .update(&connected, &Networks::default(), &[], now)
                .is_some()
        );
        assert!(
            tracker
                .update(&connected, &Networks::default(), &[], now)
                .is_none()
        );
    }

    #[test]
    fn a_lost_session_reconnects_then_reports_the_coordinator_gone() {
        let mut tracker = OngoingTracker::default();
        let start = Instant::now();
        let first = tracker
            .update(
                &status(SessionState::Connecting, 0),
                &Networks::default(),
                &[],
                start,
            )
            .unwrap();
        assert_eq!(first.state, OngoingState::Connecting);
        tracker.update(
            &status(SessionState::Connected, 2),
            &Networks::default(),
            &[],
            start,
        );
        let lost = status(
            SessionState::Disconnected {
                reason: "timeout".to_owned(),
            },
            2,
        );
        let reconnecting = tracker
            .update(&lost, &Networks::default(), &[], start)
            .unwrap();
        assert_eq!(reconnecting.state, OngoingState::Reconnecting);
        assert_eq!(reconnecting.title, "Reconectando a acme.example");
        assert_eq!(reconnecting.text, "Probando de nuevo");
        let later = start + UNREACHABLE_AFTER;
        let gone = tracker
            .update(&lost, &Networks::default(), &[], later)
            .unwrap();
        assert_eq!(gone.state, OngoingState::CoordinatorUnreachable);
        assert_eq!(gone.title, "acme.example: coordinador sin conexión");
        assert_eq!(gone.text, "Tus dispositivos siguen conectados");
    }

    #[test]
    fn waiting_for_approval_shows_the_code() {
        let mut tracker = OngoingTracker::default();
        let notice = tracker
            .update(
                &status(SessionState::PendingApproval, 0),
                &Networks::default(),
                &[],
                Instant::now(),
            )
            .unwrap();
        assert_eq!(notice.title, "Esperando aprobación en acme.example");
        assert_eq!(notice.text, "Código 4F2A 9C10");
    }

    #[test]
    fn an_exit_node_in_use_is_named() {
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
            .update(&connected, &Networks::default(), &exits, Instant::now())
            .unwrap();
        assert_eq!(
            notice.big_text.as_deref(),
            Some("4 dispositivos en línea. Tu tráfico de internet sale por madrid-1.")
        );
    }
}
