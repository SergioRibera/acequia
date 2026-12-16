//! Short sessions of a registered device that has no session running: a
//! saved network the device does not use right now.
//!
//! - [`check`] authenticates and tells where the device stands (admitted,
//!   still waiting for approval, refused), then closes: how a device
//!   learns that a dormant network approved it.
//! - [`leave`] authenticates and asks the coordinator to revoke the device
//!   ([`ClientMessage::Leave`]): "Dar de baja este equipo".
//!
//! Neither may run while a [`crate::Session`] with the same key is up:
//! the coordinator keeps one session per key, so the second connection
//! would replace the first.

use acequia_core::control::{
    Approval, AuthRejection, AuthResult, Authenticate, ClientMessage, ServerMessage,
};
use acequia_core::{DeviceId, OrgPublicKey};

use crate::driver::Connection;
use crate::enroll::{AskError, greet};
use crate::{Disconnect, SessionConfig};

/// Where a device stands with its organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Admitted: netmaps follow on a session.
    Admitted,
    /// Registered, waiting for an admin's approval.
    Pending,
    /// The coordinator refused it (revoked, rejected, unknown, another
    /// key).
    Refused(AuthRejection),
}

/// Authenticates as `device` and reports where it stands, on a connection
/// of its own that is closed afterwards. `org_key` is the organization key
/// the device pinned when it registered.
///
/// # Errors
///
/// [`AskError`] when the coordinator cannot be reached or does not speak
/// for the pinned organization.
pub async fn check(
    config: &SessionConfig,
    device: DeviceId,
    org_key: OrgPublicKey,
) -> Result<Standing, AskError> {
    let mut connection = Connection::open(config, None).await?;
    let standing = standing(&mut connection, config, device, org_key).await;
    connection.close().await;
    standing
}

/// Authenticates as `device` and asks its coordinator to revoke it. A
/// device the coordinator already refuses (revoked, rejected, unknown)
/// counts as gone.
///
/// # Errors
///
/// [`AskError`] when the coordinator cannot be reached, does not speak for
/// the pinned organization or does not confirm.
pub async fn leave(
    config: &SessionConfig,
    device: DeviceId,
    org_key: OrgPublicKey,
) -> Result<(), AskError> {
    let mut connection = Connection::open(config, None).await?;
    let left = depart(&mut connection, config, device, org_key).await;
    connection.close().await;
    left
}

async fn authenticate(
    connection: &mut Connection,
    config: &SessionConfig,
    device: DeviceId,
    org_key: OrgPublicKey,
) -> Result<Option<AuthRejection>, AskError> {
    greet(connection, config, Some(org_key)).await?;
    connection
        .send(ClientMessage::Authenticate(Authenticate {
            device,
            netmap: None,
            outbound_budget: 0,
            on_demand: Vec::new(),
        }))
        .await?;
    loop {
        match connection.receive_within(config.timeout).await? {
            ServerMessage::Auth(AuthResult::Accepted { .. }) => return Ok(None),
            ServerMessage::Auth(AuthResult::Rejected(reason)) => return Ok(Some(reason)),
            ServerMessage::Error(error) => return Err(AskError::Control(error)),
            ServerMessage::Keepalive(_) => {}
            _ => {
                return Err(AskError::Unreachable(Disconnect::Protocol(
                    "expected the authentication result",
                )));
            }
        }
    }
}

async fn standing(
    connection: &mut Connection,
    config: &SessionConfig,
    device: DeviceId,
    org_key: OrgPublicKey,
) -> Result<Standing, AskError> {
    if let Some(reason) = authenticate(connection, config, device, org_key).await? {
        return Ok(Standing::Refused(reason));
    }
    // A waiting device hears `Approval(Pending)` first; an admitted one
    // gets its relay offer, posture checks and netmap.
    loop {
        match connection.receive_within(config.timeout).await? {
            ServerMessage::Approval(Approval::Pending) => return Ok(Standing::Pending),
            ServerMessage::Keepalive(_) | ServerMessage::Notice(_) => {}
            ServerMessage::Auth(AuthResult::Rejected(reason)) => {
                return Ok(Standing::Refused(reason));
            }
            ServerMessage::Error(error) => return Err(AskError::Control(error)),
            _ => return Ok(Standing::Admitted),
        }
    }
}

async fn depart(
    connection: &mut Connection,
    config: &SessionConfig,
    device: DeviceId,
    org_key: OrgPublicKey,
) -> Result<(), AskError> {
    if authenticate(connection, config, device, org_key)
        .await?
        .is_some()
    {
        return Ok(());
    }
    connection.send(ClientMessage::Leave).await?;
    loop {
        match connection.receive_within(config.timeout).await? {
            ServerMessage::Left | ServerMessage::Auth(AuthResult::Rejected(_)) => return Ok(()),
            ServerMessage::Error(error) => return Err(AskError::Control(error)),
            // The session's first messages (relay offer, netmap, notices).
            _ => {}
        }
    }
}
