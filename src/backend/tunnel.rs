//! The real backend on phones: the desktop's service API, carried to the
//! tunnel through istmo's VPN plugin.
//!
//! The backend is [`super::ipc::IpcBackend`]; the node is the tunnel the
//! OS runs in another process (`:tunnel` on Android, the packet tunnel
//! extension on iOS), sharing no memory with this one.
//!
//! [`TunnelTransport`] sends `acequia_ipc::tunnel::AppMessage`s with
//! `VpnClient::send_message` and turns `VpnClient::tunnel_messages` into the
//! subscription's events. It also drives the OS tunnel, which only runs
//! while the device is connected: `Up`, `Login` and `Join` start it (asking
//! for the VPN consent first) when it does not run, `Down` stops it once the
//! node saved its choice, and reads while it is down are answered from the
//! last state the tunnel reported, kept in the app's data directory.
//!
//! Every request runs on a worker thread ([`super::offload`]): waiting for
//! the node, the coordinator behind it or the VPN consent never holds the
//! UI thread, which on Android also answers the activity's lifecycle.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use acequia_ipc::transport::{BoxFuture, Subscription, Transport, TransportError};
use acequia_ipc::tunnel::{AppMessage, StartOptions, answer_wait};
use acequia_ipc::{
    Event, InvitePreview, IpcError, LoginState, MAX_ADMIN_REQUEST_BYTES, MAX_MESSAGE_BYTES, Reply,
    Request, Response, SessionState, Status, Topics, TunnelState, codec,
};
use futures_util::future::{Either, select};
use istmo_vpn::{Consent, VpnClient, VpnError, VpnProfile};

use super::offload::{WorkerGone, offload, sleep};

/// Name of the VPN profile the OS shows.
const PROFILE_NAME: &str = "Acequia";
/// How long a start waits for the tunnel to answer requests.
const START_WAIT: Duration = Duration::from_secs(20);
/// How often a start asks whether the tunnel answers yet.
const START_POLL: Duration = Duration::from_millis(250);

/// Why the tunnel could not be reached.
#[derive(Debug, thiserror::Error)]
enum TunnelUnreachable {
    #[error("the tunnel is not running")]
    NotRunning,
    #[error("the VPN plugin is not available: {0}")]
    Plugin(String),
    #[error("the tunnel did not answer within {0:?}")]
    TimedOut(Duration),
    #[error("the VPN was not allowed")]
    Consent,
    #[error("the tunnel did not start: {0}")]
    Start(String),
    #[error("malformed message")]
    Codec,
    #[error(transparent)]
    Worker(#[from] WorkerGone),
}

/// The app's side of the tunnel.
#[derive(Debug)]
pub struct TunnelTransport {
    tunnel: Arc<Tunnel>,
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
            tunnel: Arc::new(Tunnel {
                vpn,
                last: Mutex::new(last),
                cache,
                topics: Mutex::new(Topics::default()),
                local: Mutex::new(Vec::new()),
            }),
        })
    }
}

/// The tunnel as the worker threads reach it.
#[derive(Debug)]
struct Tunnel {
    vpn: VpnClient,
    /// The last status the tunnel reported, for reads while it is down.
    last: Mutex<Option<Status>>,
    cache: PathBuf,
    /// Every topic the app's subscriptions asked for. The node keeps one
    /// set of topics for the whole app, so each subscription sends the
    /// union and filters what it receives, and a node started again is
    /// told the union before anything else.
    topics: Mutex<Topics>,
    /// The app's live subscriptions, to hand them what a node started
    /// again answers when it is told the topics: it publishes nothing of
    /// what happened before, so without this the screens would keep the
    /// state from before the start until the next change.
    local: Mutex<Vec<flume::Sender<Vec<u8>>>>,
}

impl Tunnel {
    /// Adds `topics` to the app's subscriptions; the union to send.
    fn subscribe_to(&self, topics: Topics) -> Topics {
        let mut union = self.topics.lock().unwrap_or_else(PoisonError::into_inner);
        *union = union.union(topics);
        *union
    }

    /// Tells a node that just started what the app subscribed to: a new
    /// node publishes nothing until asked.
    async fn resubscribe(&self) {
        let topics = *self.topics.lock().unwrap_or_else(PoisonError::into_inner);
        if !topics.any() {
            return;
        }
        let snapshot = match self
            .send(
                &AppMessage::Subscribe(topics),
                answer_wait(&Request::Status),
            )
            .await
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                log::warn!("the tunnel was not told the app's topics: {error}");
                return;
            }
        };
        let Ok(events) = codec::decode::<Vec<Event>>(&snapshot, MAX_MESSAGE_BYTES as usize) else {
            return;
        };
        let encoded: Vec<Vec<u8>> = events
            .iter()
            .filter_map(|event| codec::encode(event).ok())
            .collect();
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|subscription| {
                encoded
                    .iter()
                    .all(|event| subscription.send(event.clone()).is_ok())
            });
    }

    fn remember(&self, reply: &Response) {
        let Ok(Reply::Status(status)) = reply else {
            return;
        };
        if let Ok(bytes) = codec::encode(status.as_ref())
            && let Err(error) = std::fs::write(&self.cache, bytes)
        {
            log::debug!("the tunnel's status was not cached: {error}");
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
        // The notification's "Desconectar" turns the device off while the
        // app may not hear it: the tunnel's own saved choice decides (its
        // process writes the same state directory this one reads).
        #[cfg(target_os = "android")]
        let turned_off = turned_off || !acequia_tunnel::mobile::wants_up();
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
        let consent = self
            .vpn
            .prepare(profile)
            .await
            .map_err(|error| TunnelUnreachable::Plugin(error.to_string()))?;
        log::info!("VPN consent: {consent:?}");
        if consent != Consent::Granted {
            return Err(TunnelUnreachable::Consent);
        }
        // Android keeps a VPN service alive only in the foreground, which
        // needs its notification from the first moment; the tunnel keeps it
        // current from then on.
        #[cfg(target_os = "android")]
        if let Err(error) = self
            .vpn
            .set_notification(Some(acequia_tunnel::mobile::connecting_notification()))
            .await
        {
            log::warn!("the VPN notification was not set: {error}");
        }
        self.vpn
            .start(options)
            .await
            .map_err(|error| TunnelUnreachable::Start(error.to_string()))?;
        // The OS reports the start before the provider answers messages.
        let status = AppMessage::Request(Request::Status);
        let deadline = std::time::Instant::now() + START_WAIT;
        while std::time::Instant::now() < deadline {
            match self.send(&status, answer_wait(&Request::Status)).await {
                Ok(_) => {
                    self.resubscribe().await;
                    return Ok(());
                }
                Err(error) => log::debug!("the tunnel does not answer yet: {error}"),
            }
            sleep(START_POLL).await;
        }
        log::warn!("the tunnel did not answer within {START_WAIT:?}");
        Err(TunnelUnreachable::Start("no answer".to_owned()))
    }

    /// Sends `message` and waits at most `wait` for the answer.
    async fn send(
        &self,
        message: &AppMessage,
        wait: Duration,
    ) -> Result<Vec<u8>, TunnelUnreachable> {
        let bytes = codec::encode(message).map_err(|_| TunnelUnreachable::Codec)?;
        // The tunnel runs in another process (Android's `:tunnel`, iOS's
        // extension); a tunnel not running answers at once.
        let answer = async move {
            self.vpn
                .send_message(bytes)
                .await
                .map_err(|error| match VpnError::from(error) {
                    VpnError::NotRunning => TunnelUnreachable::NotRunning,
                    other => TunnelUnreachable::Plugin(other.to_string()),
                })
        };
        match select(Box::pin(answer), Box::pin(sleep(wait))).await {
            Either::Left((answer, _)) => answer,
            Either::Right(((), _)) => Err(TunnelUnreachable::TimedOut(wait)),
        }
    }

    async fn request(&self, body: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        let request = codec::decode::<Request>(&body, MAX_ADMIN_REQUEST_BYTES)
            .map_err(TransportError::new)?;
        let wait = answer_wait(&request);
        let message = AppMessage::Request(request.clone());
        let answer = match self.send(&message, wait).await {
            Ok(answer) => answer,
            // A running tunnel that is slow may still apply the request:
            // never start another one over it.
            Err(TunnelUnreachable::TimedOut(after)) => {
                return Err(TransportError::timed_out(after));
            }
            Err(_) => match &request {
                // Nothing runs: these bring the tunnel up.
                Request::Up => encode(&self.started(&StartOptions::default()).await)?,
                Request::Login(login) => encode(
                    &self
                        .started(&StartOptions {
                            login: Some((**login).clone()),
                            join: None,
                        })
                        .await,
                )?,
                Request::Join(join) => encode(
                    &self
                        .started(&StartOptions {
                            login: None,
                            join: Some((**join).clone()),
                        })
                        .await,
                )?,
                // A registered device whose tunnel is not running (the app
                // was closed or killed): bring it back, unless the last
                // state says it was turned off.
                Request::Status if self.resumes() => {
                    match self.start(&StartOptions::default()).await {
                        Ok(()) => self
                            .send(&message, wait)
                            .await
                            .map_err(|error| match error {
                                TunnelUnreachable::TimedOut(after) => {
                                    TransportError::timed_out(after)
                                }
                                other => TransportError::new(other),
                            })?,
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

    /// Starts the tunnel with `options`, as the answer to the request that
    /// asked for it.
    async fn started(&self, options: &StartOptions) -> Response {
        self.start(options)
            .await
            .map(|()| Reply::Done)
            .map_err(start_error)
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
        pollster::block_on(self.tunnel.request(body.to_vec()))
    }

    fn request_async(&self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
        let tunnel = Arc::clone(&self.tunnel);
        let answer = offload("acequia-tunnel-request", move || async move {
            tunnel.request(body).await
        });
        Box::pin(async move {
            answer
                .await
                .map_err(|error| TransportError::new(TunnelUnreachable::from(error)))?
        })
    }

    fn subscribe(&self, topics: &[u8]) -> Result<Box<dyn Subscription>, TransportError> {
        let topics = codec::decode::<Topics>(topics, MAX_ADMIN_REQUEST_BYTES)
            .map_err(TransportError::new)?;
        let union = self.tunnel.subscribe_to(topics);
        let snapshot = pollster::block_on(
            self.tunnel
                .send(&AppMessage::Subscribe(union), answer_wait(&Request::Status)),
        )
        .map_err(TransportError::new)?;
        let snapshot = codec::decode::<Vec<Event>>(&snapshot, MAX_MESSAGE_BYTES as usize)
            .map_err(TransportError::new)?
            .into_iter()
            .filter(|event| topics.wants(event))
            .collect::<Vec<_>>();
        Ok(Box::new(TunnelEvents {
            snapshot: codec::encode(&snapshot).map_err(TransportError::new)?,
            events: self.tunnel.events()?,
            topics,
        }))
    }
}

impl Tunnel {
    /// The node's events, as the VPN plugin carries its tunnel messages.
    fn events(&self) -> Result<flume::Receiver<Vec<u8>>, TransportError> {
        let stream = self
            .vpn
            .tunnel_messages()
            .map_err(|error| TransportError::new(TunnelUnreachable::Plugin(error.to_string())))?;
        let (events, receiver) = flume::unbounded();
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(events.clone());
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
        Ok(receiver)
    }
}

/// Events of a subscription: the tunnel's messages, each an encoded
/// `acequia_ipc::Event`.
#[derive(Debug)]
struct TunnelEvents {
    snapshot: Vec<u8>,
    events: flume::Receiver<Vec<u8>>,
    /// What this subscription asked for: the tunnel hands every
    /// subscription each event any of them asked for.
    topics: Topics,
}

impl TunnelEvents {
    fn wanted(&self, bytes: &[u8]) -> bool {
        codec::decode::<Event>(bytes, MAX_MESSAGE_BYTES as usize)
            .is_ok_and(|event| self.topics.wants(&event))
    }
}

impl Subscription for TunnelEvents {
    fn snapshot(&self) -> &[u8] {
        &self.snapshot
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, TransportError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self.events.recv_timeout(left) {
                Ok(bytes) if self.wanted(&bytes) => return Ok(Some(bytes)),
                Ok(_) => {}
                Err(flume::RecvTimeoutError::Timeout) => return Ok(None),
                Err(flume::RecvTimeoutError::Disconnected) => {
                    return Err(TransportError::new(TunnelUnreachable::Start(
                        "the tunnel stopped".to_owned(),
                    )));
                }
            }
        }
    }

    fn recv_async(&self) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            loop {
                let bytes = self.events.recv_async().await.map_err(|_| {
                    TransportError::new(TunnelUnreachable::Start("the tunnel stopped".to_owned()))
                })?;
                if self.wanted(&bytes) {
                    return Ok(bytes);
                }
            }
        })
    }
}
