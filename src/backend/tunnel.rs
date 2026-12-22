//! The real backend on phones: the desktop's service API, carried to the
//! tunnel through istmo's VPN plugin.
//!
//! The backend is [`super::ipc::IpcBackend`]; the node is the tunnel the
//! OS runs in another process (`:tunnel` on Android, the packet tunnel
//! extension on iOS), sharing no memory with this one.
//!
//! [`TunnelTransport`] sends `acequia_ipc::tunnel::AppMessage`s to the
//! tunnel and turns its messages into the subscription's events. It also
//! drives the OS tunnel, which only runs while the device is connected:
//! `Up`, `Login` and `Join` start it (asking for the VPN consent first)
//! when it does not run, `Down` stops it once the node saved its choice,
//! and reads while it is down are answered from the last state the tunnel
//! reported, kept in the app's data directory.
//!
//! What the OS does is behind [`OsTunnel`]: istmo's `VpnClient` on phones,
//! a tunnel node in the test process for the lab tests.
//!
//! Every request runs on a worker thread ([`super::offload`]): waiting for
//! the node, the coordinator behind it or the VPN consent never holds the
//! UI thread, which on Android also answers the activity's lifecycle.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use acequia_ipc::transport::{BoxFuture, Subscription, Transport, TransportError};
use acequia_ipc::tunnel::{AppMessage, StartOptions, answer_wait};
use acequia_ipc::{
    Event, InvitePreview, IpcError, LoginState, MAX_ADMIN_REQUEST_BYTES, MAX_MESSAGE_BYTES, Reply,
    Request, Response, SessionState, Status, Topics, TunnelState, codec,
};
use futures_util::future::{Either, select};

use super::offload::{WorkerGone, offload, sleep};

/// How long a start waits for the tunnel to answer requests.
const START_WAIT: Duration = Duration::from_secs(20);
/// How often a start asks whether the tunnel answers yet.
const START_POLL: Duration = Duration::from_millis(250);

/// A future of an [`OsTunnel`].
pub type OsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, OsTunnelError>> + Send + 'a>>;

/// What the OS answered about its tunnel.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OsTunnelError {
    /// No tunnel runs: nothing answers messages.
    #[error("the tunnel is not running")]
    NotRunning,
    /// The person did not allow the VPN.
    #[error("the VPN was not allowed")]
    Consent,
    /// Anything else the plugin or the OS reported.
    #[error("{0}")]
    Failed(String),
}

/// What the tunnel's process saved about the device, read without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedDevice {
    /// A network is registered and active.
    pub registered: bool,
    /// The device was not turned off (the tunnel's saved choice).
    pub wants_up: bool,
}

/// The OS tunnel as the app reaches it.
pub trait OsTunnel: Send + Sync + std::fmt::Debug + 'static {
    /// Asks for the VPN consent and starts the tunnel with the encoded
    /// `StartOptions`.
    fn start(&self, options: Vec<u8>) -> OsFuture<'_, ()>;
    /// Sends one encoded `AppMessage` and returns the tunnel's answer.
    fn send(&self, message: Vec<u8>) -> OsFuture<'_, Vec<u8>>;
    /// The tunnel's messages to the app, each an encoded `Event`.
    ///
    /// # Errors
    ///
    /// [`OsTunnelError`] when the plugin cannot carry them.
    fn messages(&self) -> Result<std::sync::mpsc::Receiver<Vec<u8>>, OsTunnelError>;
    /// Stops the tunnel.
    fn stop(&self) -> OsFuture<'_, ()>;
    /// What the tunnel's process saved about the device.
    fn saved(&self) -> SavedDevice;
    /// The networks the tunnel saved, read from its files while it does not
    /// run; none where they cannot be read from the app's process.
    fn saved_networks(&self) -> acequia_ipc::Networks {
        acequia_ipc::Networks::default()
    }
}

/// Why the tunnel could not be reached.
#[derive(Debug, thiserror::Error)]
enum TunnelUnreachable {
    #[error(transparent)]
    Os(#[from] OsTunnelError),
    #[error("the tunnel did not answer within {0:?}")]
    TimedOut(Duration),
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
    /// The transport over `os`, keeping the tunnel's last status in
    /// `cache`.
    #[must_use]
    pub fn with(os: Arc<dyn OsTunnel>, cache: PathBuf) -> Arc<Self> {
        let last = std::fs::read(&cache)
            .ok()
            .and_then(|bytes| codec::decode::<Status>(&bytes, MAX_MESSAGE_BYTES as usize).ok());
        Arc::new(Self {
            tunnel: Arc::new(Tunnel {
                os,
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
    os: Arc<dyn OsTunnel>,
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
    /// tunnel's state names an active network and neither the tunnel's
    /// saved choice nor the last reported state turned the device off.
    fn resumes(&self) -> bool {
        let saved = self.os.saved();
        let turned_off = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|status| {
                !status.want_up && matches!(status.login, LoginState::LoggedIn(_))
            });
        saved.registered && saved.wants_up && !turned_off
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
            // The saved networks are files the tunnel keeps: shown as they
            // are, the active one included, while the tunnel is stopped.
            Request::Networks => Ok(Reply::Networks(Box::new(self.os.saved_networks()))),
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
                    &self.os.saved_networks(),
                ))))
            }
            _ => Err(IpcError::Offline),
        }
    }

    /// Asks for the VPN consent and starts the tunnel with `options`.
    async fn start(&self, options: &StartOptions) -> Result<(), TunnelUnreachable> {
        let options = codec::encode(options).map_err(|_| TunnelUnreachable::Codec)?;
        self.os.start(options).await?;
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
        let answer = async move { self.os.send(bytes).await.map_err(TunnelUnreachable::from) };
        match select(Box::pin(answer), Box::pin(sleep(wait))).await {
            Either::Left((answer, _)) => answer,
            Either::Right(((), _)) => Err(TunnelUnreachable::TimedOut(wait)),
        }
    }

    /// Sends `message` to a tunnel that just started.
    async fn forward(
        &self,
        message: &AppMessage,
        wait: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.send(message, wait).await.map_err(|error| match error {
            TunnelUnreachable::TimedOut(after) => TransportError::timed_out(after),
            other => TransportError::new(other),
        })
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
                // Nothing runs: bring the tunnel up, then turn the device
                // on there. A tunnel the app starts keeps the device's
                // saved choice, which `Down` turned off.
                Request::Up => match self.start(&StartOptions::default()).await {
                    Ok(()) => self.forward(&message, wait).await?,
                    Err(error) => encode(&Err(start_error(error)))?,
                },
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
                        Ok(()) => self.forward(&message, wait).await?,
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
            if let Err(error) = self.os.stop().await {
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

    /// The node's events, as the OS carries its tunnel messages.
    fn events(&self) -> Result<flume::Receiver<Vec<u8>>, TransportError> {
        let stream = self
            .os
            .messages()
            .map_err(|error| TransportError::new(TunnelUnreachable::Os(error)))?;
        let (events, receiver) = flume::unbounded();
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(events.clone());
        std::thread::Builder::new()
            .name("acequia-tunnel-events".into())
            .spawn(move || {
                while let Ok(bytes) = stream.recv() {
                    if events.send(bytes).is_err() {
                        return;
                    }
                }
            })
            .map_err(TransportError::new)?;
        Ok(receiver)
    }
}

fn start_error(error: TunnelUnreachable) -> IpcError {
    match error {
        TunnelUnreachable::Os(OsTunnelError::Consent) => IpcError::Denied,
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

#[cfg(any(target_os = "android", target_os = "ios"))]
pub use phone::IstmoTunnel;

#[cfg(any(target_os = "android", target_os = "ios"))]
mod phone {
    use super::{OsFuture, OsTunnel, OsTunnelError, SavedDevice};
    use acequia_ipc::codec;
    use acequia_ipc::tunnel::StartOptions;
    use istmo_vpn::{Consent, VpnClient, VpnError, VpnProfile};

    /// Name of the VPN profile the OS shows.
    const PROFILE_NAME: &str = "Acequia";

    /// The tunnel the OS runs, through istmo's VPN plugin.
    #[derive(Debug)]
    pub struct IstmoTunnel(pub VpnClient);

    impl OsTunnel for IstmoTunnel {
        fn start(&self, options: Vec<u8>) -> OsFuture<'_, ()> {
            Box::pin(async move {
                // The profile's configuration is what always-on and
                // on-demand starts read: they resume the registered device.
                let resume = codec::encode(&StartOptions::default())
                    .map_err(|error| OsTunnelError::Failed(error.to_string()))?;
                let mut profile = VpnProfile::new(PROFILE_NAME, "acequia");
                profile.provider_configuration = resume;
                let consent = self
                    .0
                    .prepare(profile)
                    .await
                    .map_err(|error| OsTunnelError::Failed(error.to_string()))?;
                log::info!("VPN consent: {consent:?}");
                if consent != Consent::Granted {
                    return Err(OsTunnelError::Consent);
                }
                // Android keeps a VPN service alive only in the foreground,
                // which needs its notification from the first moment; the
                // tunnel keeps it current from then on.
                #[cfg(target_os = "android")]
                if let Err(error) = self
                    .0
                    .set_notification(Some(acequia_tunnel::mobile::connecting_notification()))
                    .await
                {
                    log::warn!("the VPN notification was not set: {error}");
                }
                self.0
                    .start(options)
                    .await
                    .map_err(|error| OsTunnelError::Failed(error.to_string()))
            })
        }

        fn send(&self, message: Vec<u8>) -> OsFuture<'_, Vec<u8>> {
            Box::pin(async move {
                self.0
                    .send_message(message)
                    .await
                    .map_err(|error| match VpnError::from(error) {
                        VpnError::NotRunning => OsTunnelError::NotRunning,
                        other => OsTunnelError::Failed(other.to_string()),
                    })
            })
        }

        fn messages(&self) -> Result<std::sync::mpsc::Receiver<Vec<u8>>, OsTunnelError> {
            let stream = self
                .0
                .tunnel_messages()
                .map_err(|error| OsTunnelError::Failed(error.to_string()))?;
            let (events, receiver) = std::sync::mpsc::channel();
            std::thread::Builder::new()
                .name("acequia-tunnel-messages".into())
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
                .map_err(|error| OsTunnelError::Failed(error.to_string()))?;
            Ok(receiver)
        }

        fn stop(&self) -> OsFuture<'_, ()> {
            Box::pin(async move {
                self.0
                    .stop()
                    .await
                    .map_err(|error| OsTunnelError::Failed(error.to_string()))
            })
        }

        fn saved(&self) -> SavedDevice {
            let registered = istmo::path::state_dir()
                .join("tunnel")
                .join("networks")
                .join("active")
                .exists();
            // The notification's "Desconectar" turns the device off while
            // the app may not hear it: the tunnel's own saved choice
            // decides (its process writes the same state directory this one
            // reads).
            #[cfg(target_os = "android")]
            let wants_up = acequia_tunnel::mobile::wants_up();
            #[cfg(not(target_os = "android"))]
            let wants_up = true;
            SavedDevice {
                registered,
                wants_up,
            }
        }

        #[cfg(target_os = "android")]
        fn saved_networks(&self) -> acequia_ipc::Networks {
            acequia_tunnel::mobile::saved_networks()
        }
    }
}
