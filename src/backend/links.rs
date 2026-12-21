//! Invite links the operating system hands to the app: a tapped
//! `acequia://join?…` link, a scanned QR code, or an `https://…/invite#…`
//! page passing one on.
//!
//! They arrive through istmo's deep-link queue (`istmo.deeplinks`), which
//! holds links that come before anyone listens (a cold start from a link).
//! On desktop the queue is fed by the launch arguments and by later
//! launches forwarded to the running instance (`desktop::start`); on
//! Android and iOS by istmo's activity and application delegate.
//!
//! Only well-formed invite links come out; anything else is dropped
//! without logging it (a link carries a secret). What a link joins is then
//! read with [`super::Backend::inspect_invite`] and shown for the person
//! to confirm before [`super::Backend::join`]. [`scan_invite`] reads one
//! from a QR code with the platform's camera scanner (istmo's barcode
//! scanner; phones only).

use acequia_i18n::t;
use istmo::IstmoError;
use istmo::plugins::{DeepLinkStream, DeepLinks};
use istmo_barcode_scanner::{BarcodeScannerClient, ScanConfig, ScanError};

use super::IncomingInvite;

/// Invite links as they arrive.
#[derive(Debug)]
pub struct InviteLinks {
    stream: DeepLinkStream,
}

impl InviteLinks {
    /// Subscribes to the process-wide runtime's deep links. The first
    /// subscriber also gets the links that arrived before it.
    ///
    /// # Errors
    ///
    /// Fails when no runtime is installed or it does not declare the
    /// deep-link plugin.
    pub fn subscribe() -> Result<Self, IstmoError> {
        Ok(Self {
            stream: DeepLinks::acquire()?.stream(),
        })
    }

    /// The next invite link; `None` once the runtime is gone.
    pub async fn next(&self) -> Option<IncomingInvite> {
        loop {
            match self.stream.recv_async().await {
                Ok(link) => {
                    if let Some(invite) = IncomingInvite::from_uri(link.uri, link.source) {
                        return Some(invite);
                    }
                    log::debug!("ignored a deep link that is not an invite link");
                }
                Err(IstmoError::ChannelClosed) => return None,
                Err(error) => log::warn!("undecodable deep link: {error}"),
            }
        }
    }
}

/// Why no invite came from the camera.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanProblem {
    /// No camera scanner here (desktop, or Android without Play
    /// services): paste the link instead.
    #[error("{}", t!("error-scan-unavailable"))]
    Unavailable,
    /// Camera access was refused.
    #[error("{}", t!("error-scan-permission-denied"))]
    PermissionDenied,
    /// The code read is not an invite link.
    #[error("{}", t!("error-scan-not-an-invite"))]
    NotAnInvite,
    /// The scanner failed.
    #[error("{}", t!("error-scan-failed", reason = _0))]
    Failed(String),
}

/// Opens the camera scanner and returns the invite link it read; `None`
/// when the person backed out.
///
/// # Errors
///
/// [`ScanProblem`] when there is no scanner, no camera permission, or
/// the code is not an invite link.
pub async fn scan_invite() -> Result<Option<IncomingInvite>, ScanProblem> {
    let client = BarcodeScannerClient::acquire().map_err(|_| ScanProblem::Unavailable)?;
    let scanned = client
        .scan(ScanConfig::qr(t!("backend-scan-invitation-code")))
        .await
        .map_err(|error| match ScanError::from(error) {
            ScanError::Unavailable => ScanProblem::Unavailable,
            ScanError::PermissionDenied => ScanProblem::PermissionDenied,
            ScanError::Backend(reason) => ScanProblem::Failed(reason),
        })?;
    let Some(code) = scanned else {
        return Ok(None);
    };
    IncomingInvite::from_uri(code.text, Some("qr".to_owned()))
        .map(Some)
        .ok_or(ScanProblem::NotAnInvite)
}

impl IncomingInvite {
    /// The invite in `uri`, when it is a well-formed invite link.
    #[must_use]
    pub fn from_uri(uri: String, source: Option<String>) -> Option<Self> {
        uri.parse::<acequia_core::InviteLink>()
            .is_ok()
            .then_some(Self { link: uri, source })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_invite_links_come_through() {
        assert!(IncomingInvite::from_uri("https://example.com/".into(), None).is_none());
        assert!(IncomingInvite::from_uri("acequia://join?v=1&p=AAAA".into(), None).is_none());
        let link = acequia_core::InviteLink::new(
            acequia_core::InviteCode::generate(acequia_core::LocalId::from([1; 16])).unwrap(),
            None,
            acequia_core::OrgDomain::try_from("acme.example").unwrap(),
            acequia_core::OrgSigningKey::from_secret(&[3; 32]).public_key(),
            vec!["vpn.acme.example".parse().unwrap()],
            acequia_core::CoordinatorKey::from([2; 32]),
        )
        .unwrap()
        .to_string();
        let invite = IncomingInvite::from_uri(link.clone(), Some("intent".into())).unwrap();
        assert_eq!(invite.link, link);
    }
}
