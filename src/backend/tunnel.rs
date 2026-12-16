//! The real backend on phones: the desktop's service API, carried to the
//! tunnel through istmo's VPN plugin.
//!
//! The backend is [`super::ipc::IpcBackend`]; the node is the tunnel the
//! OS runs (in this process on Android, in the packet tunnel extension on
//! iOS).
//!
//! [`TunnelTransport`] sends `acequia_ipc::tunnel::AppMessage`s with
//! `VpnClient::send_message` and turns `VpnClient::tunnel_messages` into the
//! subscription's events. It also drives the OS tunnel, which only runs
//! while the device is connected: `Up`, `Login` and `Join` start it (asking
//! for the VPN consent first) when it does not run, `Down` stops it once the
//! node
//! saved its choice, and reads while it is down are answered from the last
//! state the tunnel reported, kept in the app's data directory.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use acequia_ipc::transport::{BoxFuture, Subscription, Transport, TransportError};
use acequia_ipc::tunnel::{AppMessage, StartOptions};
use acequia_ipc::{
    InvitePreview, IpcError, LoginState, MAX_ADMIN_REQUEST_BYTES, MAX_MESSAGE_BYTES, Reply,
    Request, Response, SessionState, Status, Topics, TunnelState, codec,
};
use istmo_vpn::{Consent, VpnClient, VpnProfile};

/// Name of the VPN profile the OS shows.
const PROFILE_NAME: &str = "Acequia";
/// How long a start waits for the tunnel to answer requests.
const START_WAIT: Duration = Duration::from_secs(20);

/// Why the tunnel could not be reached.
#[derive(Debug, thiserror::Error)]
enum TunnelUnreachable {
    #[error("the VPN plugin is not available: {0}")]
    Plugin(String),
    #[error("the VPN was not allowed")]
    Consent,
    #[error("the tunnel did not start: {0}")]
    Start(String),
    #[error("malformed message")]
    Codec,
}

/// The app's side of the tunnel.
#[derive(Debug)]
pub struct TunnelTransport {
    vpn: VpnClient,
    /// The last status the tunnel reported, for reads while it is down.
    last: Mutex<Option<Status>>,
    cache: PathBuf,
}

impl TunnelTransport {
    /// The transport over `vpn`.
    #[must_use]
    pub fn new(vpn: VpnClient) -> Arc<Self> {
        let cache = istmo::path::data_dir().join("tunnel-status");
        let last = std::fs::read(&cache)
            .ok()
            .and_then(|bytes| codec::decode::<Status>(&bytes, MAX_MESSAGE_BYTES as usize).ok());
        Arc::new(Self {
            vpn,
            last: Mutex::new(last),
            cache,
        })
    }

    fn remember(&self, reply: &Response) {
        let Ok(Reply::Status(status)) = reply else {
            return;
        };
        if let Ok(bytes) = codec::encode(status.as_ref()) {
            let _ = std::fs::write(&self.cache, bytes);
        }
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((**status).clone());
    }

    /// Whether a registration is saved and was not turned off: the
    /// tunnel's state directory names an active network and the last
    /// reported state (if any) wanted the node up.
    fn resumes(&self) -> bool {
        let registered = istmo::path::state_dir()
            .join("tunnel")
            .join("networks")
            .join("active")
            .exists();
        let turned_off = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|status| {
                !status.want_up && matches!(status.login, LoginState::LoggedIn(_))
            });
        registered && !turned_off
    }

    /// The last status, shown as down: the tunnel does not run.
    fn offline(&self, request: &Request) -> Response {
        match request {
            Request::Status => {
                let last = self
                    .last
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                // Nothing reported yet (first start): a node that never
                // registered, so the app offers onboarding instead of
                // waiting for a tunnel that only starts with a login.
                let Some(mut status) = last else {
                    return Ok(Reply::Status(Box::new(Status::unregistered(env!(
                        "CARGO_PKG_VERSION"
                    )))));
                };
                status.want_up = false;
                status.session = SessionState::Idle;
                status.tunnel = TunnelState::Down;
                status.netmap = None;
                status.traffic = acequia_ipc::Traffic::default();
                Ok(Reply::Status(Box::new(status)))
            }
            Request::Down | Request::Logout => Ok(Reply::Done),
            // A link is read without the tunnel; the registration is the
            // last one the tunnel reported.
            Request::InspectInvite(link) => {
                let login = self
                    .last
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .map_or(LoginState::LoggedOut, |status| status.login.clone());
                Ok(Reply::Invite(Box::new(InvitePreview::new(
                    link,
                    &login,
                    &acequia_ipc::Networks::default(),
                ))))
            }
            _ => Err(IpcError::Offline),
        }
    }

    /// Asks for the VPN consent and starts the tunnel with `options`.
    async fn start(&self, options: &StartOptions) -> Result<(), TunnelUnreachable> {
        let options = codec::encode(options).map_err(|_| TunnelUnreachable::Codec)?;
        // The profile's configuration is what always-on and on-demand
        // starts read: they resume the registered device.
        let resume =
            codec::encode(&StartOptions::default()).map_err(|_| TunnelUnreachable::Codec)?;
        let mut profile = VpnProfile::new(PROFILE_NAME, "acequia");
        profile.provider_configuration = resume;
        log::info!("asking for the VPN consent");
        let consent = self
            .vpn
            .prepare(profile)
            .await
            .map_err(|error| TunnelUnreachable::Plugin(error.to_string()))?;
        log::info!("VPN consent: {consent:?}");
        if consent != Consent::Granted {
            return Err(TunnelUnreachable::Consent);
        }
        self.vpn
            .start(options)
            .await
            .map_err(|error| TunnelUnreachable::Start(error.to_string()))?;
        log::info!("VPN started; waiting for the tunnel to answer");
        // The OS reports the start before the provider answers messages.
        let deadline = std::time::Instant::now() + START_WAIT;
        while std::time::Instant::now() < deadline {
            match self.send(&AppMessage::Request(Request::Status)).await {
                Ok(_) => {
                    log::info!("the tunnel answers");
                    return Ok(());
                }
                Err(error) => log::debug!("the tunnel does not answer yet: {error}"),
            }
            super::sleep(Duration::from_millis(250)).await;
        }
        log::warn!("the tunnel did not answer within {START_WAIT:?}");
        Err(TunnelUnreachable::Start("no answer".to_owned()))
    }

    /// [`Self::start`] on this thread. Waits woken from other threads
    /// (timers, the tunnel's runtime) do not resume in the app's executor
    /// on Android; the start takes a fraction of a second.
    fn start_blocking(&self, options: &StartOptions) -> Result<(), TunnelUnreachable> {
        pollster::block_on(self.start(options))
    }

    async fn send(&self, message: &AppMessage) -> Result<Vec<u8>, TunnelUnreachable> {
        let bytes = codec::encode(message).map_err(|_| TunnelUnreachable::Codec)?;
        // Android runs the tunnel in this process: ask the node directly.
        // The plugin's round trip back into this process never answers, so
        // a node not running yet is reported as such and asked again.
        #[cfg(target_os = "android")]
        {
            let Some(answer) = acequia_tunnel::mobile::local::request(bytes) else {
                log::info!("local tunnel: not running");
                return Err(TunnelUnreachable::Plugin(
                    "the tunnel is not running".to_owned(),
                ));
            };
            log::info!("local tunnel: asking");
            let timeout = Box::pin(super::sleep(Duration::from_secs(3)));
            let answer = match futures_util::future::select(Box::pin(answer), timeout).await {
                futures_util::future::Either::Left((answer, _)) => answer,
                futures_util::future::Either::Right(_) => None,
            };
            log::info!("local tunnel: answered={}", answer.is_some());
            return answer
                .ok_or_else(|| TunnelUnreachable::Plugin("the tunnel did not answer".to_owned()));
        }
        #[cfg(not(target_os = "android"))]
        self.vpn
            .send_message(bytes)
            .await
            .map_err(|error| TunnelUnreachable::Plugin(error.to_string()))
    }

    async fn request_inner(&self, body: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        let request = codec::decode::<Request>(&body, MAX_ADMIN_REQUEST_BYTES)
            .map_err(TransportError::new)?;
        let message = AppMessage::Request(request.clone());
        let answer = match self.send(&message).await {
            Ok(answer) => answer,
            Err(_) => match &request {
                // Nothing runs: these bring the tunnel up.
                Request::Up => {
                    let started = self.start_blocking(&StartOptions::default());
                    encode(&started.map(|()| Reply::Done).map_err(start_error))?
                }
                Request::Login(login) => {
                    let options = StartOptions {
                        login: Some((**login).clone()),
                        join: None,
                    };
                    let started = self.start_blocking(&options);
                    encode(&started.map(|()| Reply::Done).map_err(start_error))?
                }
                Request::Join(join) => {
                    let options = StartOptions {
                        login: None,
                        join: Some((**join).clone()),
                    };
                    let started = self.start_blocking(&options);
                    encode(&started.map(|()| Reply::Done).map_err(start_error))?
                }
                // A registered device whose tunnel is not running (the app
                // was closed or killed): bring it back, unless the last
                // state says it was turned off.
                Request::Status if self.resumes() => {
                    match self.start_blocking(&StartOptions::default()) {
                        Ok(()) => self.send(&message).await.map_err(TransportError::new)?,
                        Err(error) => {
                            log::warn!("resuming the tunnel failed: {error}");
                            encode(&self.offline(&request))?
                        }
                    }
                }
                _ => encode(&self.offline(&request))?,
            },
        };
        let response = codec::decode::<Response>(&answer, MAX_MESSAGE_BYTES as usize)
            .map_err(TransportError::new)?;
        self.remember(&response);
        if matches!(request, Request::Down | Request::Logout) && response.is_ok() {
            // The node saved the choice; the OS tunnel ends with it.
            if let Err(error) = self.vpn.stop().await {
                log::warn!("stopping the VPN failed: {error}");
            }
        }
        Ok(answer)
    }
}

fn start_error(error: TunnelUnreachable) -> IpcError {
    match error {
        TunnelUnreachable::Consent => IpcError::Denied,
        other => IpcError::Failed(other.to_string()),
    }
}

fn encode(response: &Response) -> Result<Vec<u8>, TransportError> {
    codec::encode(response).map_err(TransportError::new)
}

impl Transport for TunnelTransport {
    fn request(&self, body: &[u8]) -> Result<Vec<u8>, TransportError> {
        pollster::block_on(self.request_inner(body.to_vec()))
    }

    fn request_async(&self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
        // Answered on this thread: a wait woken by another thread (the
        // tunnel's runtime, a timer) never resumes in the app's executor
        // on Android, and the node answers in-process within milliseconds.
        let answer = pollster::block_on(self.request_inner(body));
        Box::pin(std::future::ready(answer))
    }

    fn subscribe(&self, topics: &[u8]) -> Result<Box<dyn Subscription>, TransportError> {
        let topics = codec::decode::<Topics>(topics, MAX_ADMIN_REQUEST_BYTES)
            .map_err(TransportError::new)?;
        let snapshot = pollster::block_on(self.send(&AppMessage::Subscribe(topics)))
            .map_err(TransportError::new)?;
        #[cfg(target_os = "android")]
        {
            let local = acequia_tunnel::mobile::local::subscribe().map_err(TransportError::new)?;
            let (events, receiver) = flume::unbounded();
            std::thread::Builder::new()
                .name("acequia-tunnel-events".into())
                .spawn(move || {
                    while let Ok(bytes) = local.recv() {
                        if events.send(bytes).is_err() {
                            return;
                        }
                    }
                })
                .map_err(TransportError::new)?;
            return Ok(Box::new(TunnelEvents {
                snapshot,
                events: receiver,
            }));
        }
        let stream = self
            .vpn
            .tunnel_messages()
            .map_err(|error| TransportError::new(TunnelUnreachable::Plugin(error.to_string())))?;
        let (events, receiver) = flume::unbounded();
        std::thread::Builder::new()
            .name("acequia-tunnel-events".into())
            .spawn(move || {
                while let Ok(item) = stream.recv() {
                    let istmo::StreamItem::Event(bytes) = item else {
                        return;
                    };
                    if events.send(bytes).is_err() {
                        return;
                    }
                }
            })
            .map_err(TransportError::new)?;
        Ok(Box::new(TunnelEvents {
            snapshot,
            events: receiver,
        }))
    }
}

/// Events of a subscription: the tunnel's messages, each an encoded
/// `acequia_ipc::Event`.
#[derive(Debug)]
struct TunnelEvents {
    snapshot: Vec<u8>,
    events: flume::Receiver<Vec<u8>>,
}

impl Subscription for TunnelEvents {
    fn snapshot(&self) -> &[u8] {
        &self.snapshot
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, TransportError> {
        match self.events.recv_timeout(timeout) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(flume::RecvTimeoutError::Timeout) => Ok(None),
            Err(flume::RecvTimeoutError::Disconnected) => Err(TransportError::new(
                TunnelUnreachable::Start("the tunnel stopped".to_owned()),
            )),
        }
    }

    fn recv_async(&self) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            self.events.recv_async().await.map_err(|_| {
                TransportError::new(TunnelUnreachable::Start("the tunnel stopped".to_owned()))
            })
        })
    }
}
