//! `sign-in`: registers this device (or links its guest account) by
//! signing in with one of the organization's identity providers.
//!
//! The coordinator runs the OIDC login; this command only carries the
//! browser round trip through istmo's web-auth plugin: a loopback listener
//! on `127.0.0.1` receives the coordinator's one-time code, checked
//! against the `state` and the coordinator's `iss`, and the code goes to
//! the service with the PKCE verifier only this process holds.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::{
    AppState, EnrollVia, LoginCode, LoginProof, LoginRedirect, LoginStart, PkceChallenge,
    PkceVerifier, ProviderId,
};
use acequia_core::{DeviceName, OrgDomain};
use acequia_ipc::{
    Client, EnrollRequest, EnrollTarget, ExitUse, LoginStartRequest, LoginState, Reply, Request,
};
use istmo_core::{Runtime, RuntimeConfig};
use istmo_opener::{DesktopOpener, Opener as _, SchemePolicy};
use istmo_web_auth::desktop::{DesktopWebAuth, LaunchFn};
use istmo_web_auth::{
    CallbackSpec, SignInOptions, WebAuthClient, WebAuthClientExt as _, WebAuthHost,
};

use super::{CliError, login_and_wait, status};

pub use istmo_web_auth::WebAuthError;
/// Shows the sign-in page: takes its URL ([`browser`] for the real one).
pub use istmo_web_auth::desktop::LaunchFn as Browser;

/// Path of the loopback callback.
const CALLBACK_PATH: &str = "/acequia/callback";

/// How long the browser round trip may take.
const SIGN_IN_WAIT: Duration = Duration::from_secs(600);

/// What `sign-in` was asked.
#[derive(Debug, Clone)]
pub struct SignIn {
    /// The provider's id; default: the organization's only provider.
    pub provider: Option<ProviderId>,
    /// Where to ask, when the device is not registered.
    pub target: EnrollTarget,
    /// Device name to ask for.
    pub name: Option<DeviceName>,
    /// How long to follow the registration; `None`: return once accepted.
    pub wait: Option<Duration>,
}

/// Opens the sign-in page: prints it (the fallback when no browser can be
/// started, or over SSH), then hands it to the default browser unless
/// `print_only`.
#[must_use]
pub fn browser(print_only: bool) -> LaunchFn {
    Arc::new(move |url: &str| {
        eprintln!("sign in at: {url}");
        if !print_only {
            // The opener starts the browser before its future is polled.
            drop(
                DesktopOpener::with_policy(SchemePolicy::only(["https", "http"]))
                    .open(url.to_owned()),
            );
        }
        Ok(())
    })
}

/// Runs the sign-in with `browser` showing the provider's page.
///
/// # Errors
///
/// [`CliError`] when the service, the coordinator or the provider refuse,
/// or the browser never comes back.
pub fn sign_in(
    client: &Client,
    request: SignIn,
    browser: LaunchFn,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let now = status(client)?;
    if matches!(now.exit.using, ExitUse::Unavailable { blocked: true, .. }) {
        eprintln!(
            "internet is blocked while the exit node is gone, so the sign-in page may not \
             open; `acequia exit off` stops using it, `acequia exit use` chooses it again"
        );
    }
    let registered = matches!(now.login, LoginState::LoggedIn(_));
    let Reply::Enrollment(view) =
        client.request(&Request::Enrollment(Box::new(request.target.clone())))?
    else {
        return Err(CliError::UnexpectedReply);
    };
    let providers = &view.info.providers;
    let provider = match (&request.provider, providers.as_slice()) {
        (Some(wanted), _) if providers.iter().any(|known| &known.id == wanted) => wanted.clone(),
        (Some(wanted), _) => {
            return Err(CliError::Argument {
                what: "provider",
                reason: format!(
                    "{} has no provider `{wanted}`; it offers {}",
                    view.domain,
                    list(providers)
                ),
            });
        }
        (None, [only]) => only.id.clone(),
        (None, []) => {
            return Err(CliError::Login(format!(
                "{} offers no sign-in provider",
                view.domain
            )));
        }
        (None, _) => {
            return Err(CliError::Argument {
                what: "provider",
                reason: format!("pass --provider: {}", list(providers)),
            });
        }
    };
    write_line(
        out,
        &format!(
            "network: {} (organization {})",
            view.domain,
            view.org_key.org_id()
        ),
    )?;
    let proof = browse(client, &request.target, provider, &view.domain, browser)?;
    if registered {
        let Reply::Linked(linked) = client.request(&Request::LinkLogin(Box::new(proof)))? else {
            return Err(CliError::UnexpectedReply);
        };
        let what = if linked.claimed {
            "this device's guest account is now yours"
        } else {
            "account linked"
        };
        return write_line(out, &format!("{what} ({})", linked.owner));
    }
    let enroll = Request::Enroll(Box::new(EnrollRequest {
        target: request.target,
        via: EnrollVia::Login(proof),
        name: request.name,
        activate: true,
    }));
    login_and_wait(client, &enroll, request.wait, out)
}

fn list(providers: &[acequia_core::control::ProviderInfo]) -> String {
    providers
        .iter()
        .map(|provider| format!("{} ({})", provider.id, provider.name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_line(out: &mut impl Write, text: &str) -> Result<(), CliError> {
    writeln!(out, "{text}").map_err(CliError::Output)
}

/// The browser round trip: returns the proof of the finished login.
fn browse(
    client: &Client,
    target: &EnrollTarget,
    provider: ProviderId,
    domain: &OrgDomain,
    browser: LaunchFn,
) -> Result<LoginProof, CliError> {
    let runtime = match Runtime::init(RuntimeConfig::inline()) {
        Ok(init) => {
            // Every call is served in this process; nothing goes out.
            let outbound = init.outbound;
            std::thread::Builder::new()
                .name("istmo-outbound".to_owned())
                .spawn(move || while outbound.recv().is_ok() {})
                .map_err(|error| CliError::Login(format!("cannot start the sign-in: {error}")))?;
            init.runtime
        }
        // A second sign-in in the same process (tests) reuses it.
        Err(_) => Runtime::global()
            .map_err(|error| CliError::Login(format!("cannot start the sign-in: {error}")))?,
    };
    runtime.register_host(WebAuthHost::new(
        DesktopWebAuth::new(&runtime).with_launcher(browser),
    ));
    let auth = WebAuthClient::from_runtime(&runtime)
        .map_err(|error| CliError::Login(format!("cannot start the sign-in: {error}")))?;
    let refused = |error: WebAuthError| CliError::Login(format!("sign-in with {domain}: {error}"));
    pollster::block_on(async {
        let flow = auth
            .begin(CallbackSpec::loopback(CALLBACK_PATH))
            .await
            .map_err(refused)?;
        let malformed =
            |what: &str| CliError::Login(format!("the browser flow minted an invalid {what}"));
        let start = LoginStart {
            provider,
            redirect: LoginRedirect::try_from(flow.redirect_uri())
                .map_err(|_| malformed("callback"))?,
            state: AppState::try_from(flow.state()).map_err(|_| malformed("state"))?,
            challenge: PkceChallenge::try_from(flow.pkce().challenge())
                .map_err(|_| malformed("challenge"))?,
        };
        let Reply::LoginStarted(started) =
            client.request(&Request::LoginStart(Box::new(LoginStartRequest {
                target: target.clone(),
                start,
            })))?
        else {
            return Err(CliError::UnexpectedReply);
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
            .map_err(refused)?;
        if let Some(error) = callback.provider_error() {
            return Err(CliError::Login(format!(
                "the sign-in was refused: {}",
                error.error
            )));
        }
        let code = callback.code().map_err(refused)?;
        Ok(LoginProof {
            code: LoginCode::try_from(code).map_err(|_| malformed("code"))?,
            verifier: PkceVerifier::try_from(flow.pkce().verifier())
                .map_err(|_| malformed("verifier"))?,
        })
    })
}
