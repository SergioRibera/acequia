//! Onboarding without an invite: which network a coordinator serves and
//! its sign-in providers (O2 to O4), signing in with a provider through
//! istmo's web-auth plugin (O4, and M18 to link a guest account), and
//! open enrollment.
//!
//! The coordinator runs the OIDC login. The app only carries the browser
//! round trip: istmo reserves a callback (a loopback listener on desktop,
//! `acequia://auth/callback` on phones) and mints the `state` and a PKCE
//! pair; the coordinator sends the browser back there with a one-time
//! code, which the service redeems with the PKCE verifier only this
//! process holds.

use acequia_i18n::t;
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::control::{
    AppState, EnrollVia, EnrollmentMode, LoginCode, LoginProof, LoginRedirect, LoginRejection,
    LoginStart, PkceChallenge, PkceVerifier, ProviderInfo,
};
use acequia_core::{JoinLink, OpenLink};
use acequia_ipc::{
    Client, EnrollRequest, EnrollTarget, LoginStartRequest, LoginState, Reply, Request,
};
use istmo_web_auth::{
    CallbackSpec, SignInOptions, WebAuthClient, WebAuthClientExt as _, WebAuthError,
};

use super::{JOIN_WAIT, join_outcome, join_refusal, map_error, unexpected};
use crate::backend::types::{CoordinatorInfo, Enrollment};
use crate::backend::{BackendError, Pending};

/// How long the browser round trip may take.
const SIGN_IN_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// The network the person is joining: where to ask and its providers.
#[derive(Clone, Debug, Default)]
pub(super) struct Joining {
    target: EnrollTarget,
    providers: Vec<ProviderInfo>,
}

/// Shared between the onboarding calls of one backend.
pub(super) type JoiningState = Arc<Mutex<Option<Joining>>>;

fn joining(state: &JoiningState) -> Option<Joining> {
    state.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// What the person typed on O2: an open join link, an invite link (whose
/// coordinator and keys it carries), or anything else, which leaves the
/// service's configured coordinator.
fn target_of(text: &str) -> Result<EnrollTarget, BackendError> {
    let text = text.trim();
    if !text.contains("://") {
        return Ok(EnrollTarget::default());
    }
    let link = text.parse::<JoinLink>().map_err(|error| {
        BackendError::Join(crate::backend::types::JoinProblem::from(
            &acequia_ipc::JoinError::from(&error),
        ))
    })?;
    let open = match link {
        JoinLink::Open(link) => link,
        JoinLink::Invite(link) => OpenLink::new(
            link.name().cloned(),
            link.domain().clone(),
            link.org_key(),
            link.coordinators().to_vec(),
            link.coordinator_key(),
        )
        .map_err(|_| unexpected())?,
    };
    Ok(EnrollTarget {
        link: Some(open),
        ..EnrollTarget::default()
    })
}

/// O2: asks the coordinator how devices join it.
pub(super) fn probe(
    client: Client,
    state: JoiningState,
    address: String,
) -> Pending<CoordinatorInfo> {
    Box::pin(async move {
        let target = target_of(&address)?;
        let reply = client
            .request_async(&Request::Enrollment(Box::new(target.clone())))
            .await
            .map_err(map_error)
            .map_err(join_refusal)?;
        let Reply::Enrollment(view) = reply else {
            return Err(unexpected());
        };
        let info = CoordinatorInfo {
            domain: view.domain.to_string(),
            providers: view
                .info
                .providers
                .iter()
                .map(|provider| provider.name.to_string())
                .collect(),
            invites_allowed: true,
            open: view.info.mode == EnrollmentMode::Open,
        };
        *state.lock().unwrap_or_else(PoisonError::into_inner) = Some(Joining {
            target,
            providers: view.info.providers,
        });
        Ok(info)
    })
}

/// The providers of this device's network, by name, for M18.
pub(super) async fn providers(client: &Client, state: &JoiningState) -> Vec<String> {
    let Ok(Reply::Enrollment(view)) = client
        .request_async(&Request::Enrollment(Box::default()))
        .await
    else {
        return Vec::new();
    };
    let names = view
        .info
        .providers
        .iter()
        .map(|provider| provider.name.to_string())
        .collect();
    *state.lock().unwrap_or_else(PoisonError::into_inner) = Some(Joining {
        target: EnrollTarget::default(),
        providers: view.info.providers,
    });
    names
}

/// O4: signs in with the provider shown as `name`. A registered device
/// links the identity to its owner; otherwise the device registers under
/// it and this follows the registration like a join does.
pub(super) fn sign_in(client: Client, state: JoiningState, name: String) -> Pending<Enrollment> {
    Box::pin(async move {
        let joining = joining(&state).unwrap_or_default();
        let provider = joining
            .providers
            .iter()
            .find(|provider| provider.name.as_str() == name || provider.id.as_str() == name)
            .map(|provider| provider.id.clone())
            .ok_or_else(|| {
                BackendError::Refused(t!("backend-isn-t-available-on-this-network", name = name))
            })?;
        let registered = matches!(
            client.request_async(&Request::Status).await.map_err(map_error)?,
            Reply::Status(status) if matches!(status.login, LoginState::LoggedIn(_))
        );
        // The browser round trip waits minutes on the plugin: off the UI
        // thread.
        let login_client = client.clone();
        let target = joining.target.clone();
        let proof = crate::backend::offload::offload("acequia-sign-in", move || async move {
            browser_login(&login_client, &target, provider).await
        })
        .await
        .map_err(|_| BackendError::Unavailable)??;
        if registered {
            match client
                .request_async(&Request::LinkLogin(Box::new(proof)))
                .await
                .map_err(map_error)
                .map_err(join_refusal)?
            {
                Reply::Linked(_) => return Ok(Enrollment::Enrolled),
                _ => return Err(unexpected()),
            }
        }
        let enroll = Request::Enroll(Box::new(EnrollRequest {
            target: joining.target,
            via: EnrollVia::Login(proof),
            name: None,
            activate: true,
        }));
        match client
            .request_async(&enroll)
            .await
            .map_err(map_error)
            .map_err(join_refusal)?
        {
            Reply::Done => join_outcome(&client, JOIN_WAIT).await,
            _ => Err(unexpected()),
        }
    })
}

/// O4 on an open network: joins as a guest.
pub(super) fn join_open(
    client: Client,
    state: JoiningState,
    device_name: String,
) -> Pending<Enrollment> {
    Box::pin(async move {
        let joining = joining(&state).unwrap_or_default();
        let name = device_name.trim();
        let name =
            if name.is_empty() {
                None
            } else {
                Some(acequia_core::DeviceName::try_from(name).map_err(|_| {
                    BackendError::Refused(t!("backend-device-name-isn-t-valid").into())
                })?)
            };
        let enroll = Request::Enroll(Box::new(EnrollRequest {
            target: joining.target,
            via: EnrollVia::Open,
            name,
            activate: true,
        }));
        match client
            .request_async(&enroll)
            .await
            .map_err(map_error)
            .map_err(join_refusal)?
        {
            Reply::Done => join_outcome(&client, JOIN_WAIT).await,
            _ => Err(unexpected()),
        }
    })
}

/// The browser round trip through istmo's web-auth plugin.
async fn browser_login(
    client: &Client,
    target: &EnrollTarget,
    provider: acequia_core::control::ProviderId,
) -> Result<LoginProof, BackendError> {
    let auth = WebAuthClient::acquire().map_err(|_| BackendError::Unavailable)?;
    let callback = if cfg!(any(target_os = "android", target_os = "ios")) {
        CallbackSpec::scheme(
            acequia_core::control::login::APP_REDIRECT_SCHEME,
            acequia_core::control::login::APP_REDIRECT_HOST,
            "/callback",
        )
    } else {
        CallbackSpec::loopback("/acequia/callback")
    };
    let flow = auth
        .begin(callback)
        .await
        .map_err(|error| web_auth(&error))?;
    let invalid = || BackendError::Refused(t!("backend-sign-in-couldn-t-be-prepared").into());
    let start = LoginStart {
        provider,
        redirect: LoginRedirect::try_from(flow.redirect_uri()).map_err(|_| invalid())?,
        state: AppState::try_from(flow.state()).map_err(|_| invalid())?,
        challenge: PkceChallenge::try_from(flow.pkce().challenge()).map_err(|_| invalid())?,
    };
    let reply = client
        .request_async(&Request::LoginStart(Box::new(LoginStartRequest {
            target: target.clone(),
            start,
        })))
        .await
        .map_err(map_error)
        .map_err(join_refusal)?;
    let Reply::LoginStarted(started) = reply else {
        return Err(unexpected());
    };
    let callback = flow
        .complete(
            started.url.clone(),
            SignInOptions {
                timeout: Some(SIGN_IN_WAIT),
                expected_issuer: Some(started.issuer.clone()),
                ..SignInOptions::default()
            },
        )
        .await
        .map_err(|error| web_auth(&error))?;
    if callback.provider_error().is_some() {
        return Err(BackendError::Refused(
            t!("backend-provider-refused-sign-in").into(),
        ));
    }
    let code = callback.code().map_err(|error| web_auth(&error))?;
    Ok(LoginProof {
        code: LoginCode::try_from(code).map_err(|_| invalid())?,
        verifier: PkceVerifier::try_from(flow.pkce().verifier()).map_err(|_| invalid())?,
    })
}

fn web_auth(error: &WebAuthError) -> BackendError {
    BackendError::Refused(
        match error {
            WebAuthError::Cancelled => t!("backend-you-canceled-sign-in"),
            WebAuthError::Timeout => t!("backend-sign-in-took-too-long"),
            WebAuthError::NoBrowser => t!("backend-there-s-no-browser-to-sign"),
            WebAuthError::AlreadyInProgress => t!("backend-sign-in-is-already-in-progress"),
            WebAuthError::StateMismatch | WebAuthError::IssuerMismatch => {
                t!("backend-sign-in-answer-doesn-t-belong")
            }
            WebAuthError::MissingCode
            | WebAuthError::PresentationUnavailable
            | WebAuthError::CallbackNotRegistered
            | WebAuthError::UnknownSession
            | WebAuthError::Unsupported(_)
            | WebAuthError::InvalidArgument(_)
            | WebAuthError::Backend(_) => t!("backend-couldn-t-sign-in"),
        }
        .into(),
    )
}

/// What the person reads when the coordinator refused a login or a
/// registration without an invite.
pub(super) fn rejection(reason: LoginRejection) -> String {
    match reason {
        LoginRejection::UnknownProvider => t!("backend-that-provider-isn-t-available-on"),
        LoginRejection::Closed => t!("backend-this-network-only-accepts-devices-with"),
        LoginRejection::Invalid => t!("backend-sign-in-isn-t-valid-try"),
        LoginRejection::Expired => t!("backend-sign-in-expired-try-again"),
        LoginRejection::NotFinished => t!("backend-sign-in-didn-t-finish"),
        LoginRejection::NotAllowed => t!("backend-this-account-has-no-access-to"),
        LoginRejection::NoAccount => {
            t!("backend-this-account-isn-t-part-of")
        }
        LoginRejection::AlreadyLinked => t!("backend-this-device-already-belongs-to-another"),
        LoginRejection::TooManyDevices => t!("backend-your-account-reached-its-device-limit"),
        LoginRejection::ProviderFailed => t!("backend-provider-didn-t-confirm-identity"),
        LoginRejection::Limited => t!("backend-too-many-attempts-try-again-later"),
        LoginRejection::Unavailable => t!("backend-this-network-doesn-t-offer-sign"),
        LoginRejection::Internal => t!("backend-coordinator-failed-try-again-later"),
    }
    .to_owned()
}
