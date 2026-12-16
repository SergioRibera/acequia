//! Login calls of a device that is not registered yet: one short
//! connection per call, closed once answered.
//!
//! A device registers without an invite in two steps:
//!
//! 1. [`ask`] how the organization lets devices join
//!    ([`LoginCall::Enrollment`]) and, to sign in with a provider, start a
//!    login ([`LoginCall::Start`]): both with the device's own static key,
//!    which the login is bound to. The app opens the returned page and gets
//!    the one-time code back through its callback.
//! 2. Start the [`crate::Session`] with [`crate::Credentials::Enroll`]
//!    (open enrollment, or the code and the app's PKCE verifier): it
//!    registers like an invite does.
//!
//! A registered device makes the same calls over its session
//! ([`crate::Session::login`]); it must not open a second connection with
//! its key, which would replace its session.

use acequia_core::control::{
    ClientHello, ClientMessage, ControlError, LoginCall, LoginRejection, LoginReply, LoginRequest,
    ProtocolVersion, RequestId, ServerHello, ServerMessage,
};
use acequia_core::{OrgDomain, OrgPublicKey};

use crate::driver::Connection;
use crate::state::End;
use crate::{Disconnect, SessionConfig, Stop};

/// What a coordinator answered a login call with.
#[derive(Debug)]
pub struct Answer {
    /// The organization key its hello presented.
    pub org_key: OrgPublicKey,
    /// The organization domain.
    pub domain: OrgDomain,
    /// The call's reply.
    pub reply: LoginReply,
}

/// Why a login call got no reply.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    /// The coordinator presented a transport key other than the pinned one.
    #[error("the coordinator's key does not match the pinned key")]
    CoordinatorKeyMismatch,
    /// The coordinator belongs to another organization than the pinned one.
    #[error("the coordinator's organization key does not match the pinned one")]
    OrgKeyMismatch {
        /// The key it presented.
        presented: Box<OrgPublicKey>,
    },
    /// The coordinator could not be reached or broke the protocol.
    #[error("cannot reach the coordinator")]
    Unreachable(#[source] Disconnect),
    /// The coordinator refused the session.
    #[error("the coordinator refused: {0}")]
    Control(ControlError),
    /// The coordinator refused the call.
    #[error(transparent)]
    Refused(#[from] LoginRejection),
}

impl From<End> for AskError {
    fn from(end: End) -> Self {
        match end {
            End::Stop(Stop::CoordinatorKeyMismatch) => Self::CoordinatorKeyMismatch,
            End::Stop(Stop::OrgKeyMismatch { presented }) => Self::OrgKeyMismatch { presented },
            End::Stop(Stop::Refused(error)) | End::Retry(Disconnect::Refused(error)) => {
                Self::Control(error)
            }
            End::Stop(Stop::Encode(_)) => {
                Self::Unreachable(Disconnect::Protocol("cannot encode a control message"))
            }
            End::Stop(Stop::Shutdown | Stop::Rejected(_)) => {
                Self::Unreachable(Disconnect::Protocol("unexpected end"))
            }
            End::Retry(reason) => Self::Unreachable(reason),
        }
    }
}

/// Makes one login call as the device holding `config.keypair`, on a
/// connection of its own, and closes it. `org_key` pins the organization:
/// a coordinator presenting another key is refused before the call is
/// sent.
///
/// # Errors
///
/// [`AskError`].
pub async fn ask(
    config: &SessionConfig,
    org_key: Option<OrgPublicKey>,
    call: LoginCall,
) -> Result<Answer, AskError> {
    let mut connection = Connection::open(config, None).await?;
    let answer = exchange(&mut connection, config, org_key, call).await;
    connection.close().await;
    answer
}

/// Exchanges hellos on a fresh connection: the coordinator's must pick a
/// version this node speaks and, when `org_key` pins one, present that
/// organization key.
pub(crate) async fn greet(
    connection: &mut Connection,
    config: &SessionConfig,
    org_key: Option<OrgPublicKey>,
) -> Result<Box<ServerHello>, AskError> {
    connection
        .send(ClientMessage::Hello(ClientHello {
            versions: ProtocolVersion::SUPPORTED,
        }))
        .await?;
    let hello = match connection.receive_within(config.timeout).await? {
        ServerMessage::Hello(hello) => hello,
        ServerMessage::Error(error) => return Err(AskError::Control(error)),
        _ => {
            return Err(AskError::Unreachable(Disconnect::Protocol(
                "expected the hello",
            )));
        }
    };
    if !ProtocolVersion::SUPPORTED.contains(hello.version) {
        return Err(AskError::Unreachable(Disconnect::Protocol(
            "the coordinator chose an unknown version",
        )));
    }
    if org_key.is_some_and(|pin| pin != hello.org_key) {
        return Err(AskError::OrgKeyMismatch {
            presented: Box::new(hello.org_key),
        });
    }
    connection.speak(hello.version, hello.org_key.org_id());
    Ok(hello)
}

async fn exchange(
    connection: &mut Connection,
    config: &SessionConfig,
    org_key: Option<OrgPublicKey>,
    call: LoginCall,
) -> Result<Answer, AskError> {
    let hello = greet(connection, config, org_key).await?;
    let id = RequestId(1);
    connection
        .send(ClientMessage::Login(Box::new(LoginRequest { id, call })))
        .await?;
    loop {
        match connection.receive_within(config.timeout).await? {
            ServerMessage::Login(response) if response.id == id => {
                return Ok(Answer {
                    org_key: hello.org_key,
                    domain: hello.domain.clone(),
                    reply: response.result?,
                });
            }
            ServerMessage::Error(error) => return Err(AskError::Control(error)),
            // Keepalive echoes and the like.
            _ => {}
        }
    }
}
