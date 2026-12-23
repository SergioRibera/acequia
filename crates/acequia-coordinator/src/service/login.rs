//! Self-service enrollment: provider logins and open joins.
//!
//! Provider logins run in three steps over the database, so the replica
//! that starts a login, the one the browser comes back to and the one the
//! node redeems the code on may all differ:
//!
//! 1. [`Coordinator::start_login`] stores a login bound to the session's
//!    static key and returns the provider's authorization URL.
//! 2. [`Coordinator::provider_callback`] (the HTTP callback) exchanges the
//!    provider's code, verifies the ID token, records the identity or the
//!    refusal and sends the browser back to the app with a one-time code.
//! 3. [`Coordinator::enroll`] registers a device with that code, or
//!    [`Coordinator::link_login`] binds the identity to the owner of an
//!    already registered device (claiming a guest account).
//!
//! Identities map to accounts by `(issuer, subject)` only: never by email,
//! so an account at one provider cannot take over a person known through
//! another.

use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::{AdminEvent, IdentityProviderView, Notice, Role};
use acequia_core::control::{
    Enroll, EnrollVia, EnrollmentInfo, EnrollmentMode, LoginLinked, LoginProof, LoginRejection,
    LoginStart, LoginStarted, Registration,
};
use acequia_core::{DeviceId, DevicePublicKey, UserId};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::Coordinator;
use super::admin::{Audience, Dispatch};
use super::users::ClaimTarget;
use crate::error::Error;
use crate::model::{Clock, Device, ExternalIdentity, GroupName, User, UserKind};
use crate::oidc::{Authorize, Oidc};
use crate::store::{LoginOutcome, LoginRow, NewDevice, Tx};

/// How long a provider login may take, from the start to the redemption of
/// its code.
pub const LOGIN_TTL: Duration = Duration::from_secs(600);

/// Logins one static key may have in progress at once.
pub const MAX_LOGINS_PER_KEY: u32 = 4;

/// How devices may join without an invite, and the providers people sign
/// in with.
#[derive(Clone, Debug, Default)]
pub struct Enrollment {
    /// The enrollment mode.
    pub mode: EnrollmentMode,
    /// Devices that join by themselves wait for an admin's approval.
    pub approval: bool,
    /// Groups accounts created by enrollment join once their first device
    /// is admitted (names missing at that time are skipped).
    pub default_groups: Vec<GroupName>,
    /// Live devices an account may have before self-service registration
    /// stops for it; `None`: no limit.
    pub max_devices_per_user: Option<u32>,
    /// The providers, when sign-in is available (providers configured and
    /// a public web address to come back to).
    pub oidc: Option<Arc<Oidc>>,
    /// Origin of the callback (`https://<web host>`), the `iss` apps check.
    pub origin: Option<String>,
}

/// What the browser is sent to after the provider's callback.
#[derive(Clone, PartialEq, Eq)]
pub enum CallbackOutcome {
    /// Back to the app: the redirect with the code and the app's state.
    App(String),
    /// No login waits for this state (unknown, answered or expired): the
    /// page says so and goes nowhere.
    Unknown,
}

impl std::fmt::Debug for CallbackOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::App(_) => "App(..)",
            Self::Unknown => "Unknown",
        })
    }
}

/// The provider's redirect to the callback.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CallbackQuery {
    /// `state`.
    pub state: Option<String>,
    /// `code`.
    pub code: Option<String>,
    /// `error`, when the provider refused.
    pub error: Option<String>,
}

impl std::fmt::Debug for CallbackQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackQuery")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// A random URL-safe token of 32 bytes (43 characters).
fn token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(Error::Randomness)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ))
}

fn hash(text: &str) -> [u8; 32] {
    *blake3::hash(text.as_bytes()).as_bytes()
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Stored form of a refusal (the variant name).
fn failure_text(rejection: LoginRejection) -> String {
    format!("{rejection:?}")
}

fn failure_from(text: &str) -> LoginRejection {
    match text {
        "NotAllowed" => LoginRejection::NotAllowed,
        "Expired" => LoginRejection::Expired,
        "UnknownProvider" => LoginRejection::UnknownProvider,
        _ => LoginRejection::ProviderFailed,
    }
}

/// The identity a redeemed login vouched for.
struct Vouched {
    identity: ExternalIdentity,
    display: Option<String>,
    provider: String,
}

impl<C: Clock> Coordinator<C> {
    /// Sets how devices may join without an invite.
    #[must_use]
    pub fn with_enrollment(mut self, enrollment: Enrollment) -> Self {
        self.enrollment = enrollment;
        self
    }

    /// How devices may join, as nodes are told.
    #[must_use]
    pub fn enrollment_info(&self) -> EnrollmentInfo {
        EnrollmentInfo {
            mode: self.enrollment.mode,
            providers: self
                .enrollment
                .oidc
                .as_ref()
                .map(|oidc| oidc.providers())
                .unwrap_or_default(),
            approval: self.enrollment.approval,
        }
    }

    /// The configured name of the provider identities under `issuer` come
    /// from.
    pub(crate) fn provider_name(&self, issuer: &str) -> Option<String> {
        self.enrollment
            .oidc
            .as_ref()
            .and_then(|oidc| oidc.name_of_issuer(issuer))
    }

    /// The configured providers, without who signs in with them.
    pub(super) fn identity_providers(&self) -> Vec<IdentityProviderView> {
        self.enrollment
            .oidc
            .as_ref()
            .map_or_else(Vec::new, |oidc| oidc.views())
    }

    fn oidc(&self) -> Result<(&Arc<Oidc>, &str), Error> {
        match (&self.enrollment.oidc, &self.enrollment.origin) {
            (Some(oidc), Some(origin)) => Ok((oidc, origin)),
            _ => Err(Error::Login(LoginRejection::Unavailable)),
        }
    }

    /// Starts a login with a provider for the session holding `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Login`] ([`LoginRejection::Unavailable`],
    /// [`LoginRejection::UnknownProvider`], [`LoginRejection::Limited`] past
    /// [`MAX_LOGINS_PER_KEY`], [`LoginRejection::ProviderFailed`] when the
    /// provider cannot be discovered), [`Error::Store`].
    pub async fn start_login(
        &self,
        key: &DevicePublicKey,
        start: &LoginStart,
    ) -> Result<LoginStarted, Error> {
        let (oidc, origin) = self.oidc()?;
        if !oidc.knows(&start.provider) {
            return Err(Error::Login(LoginRejection::UnknownProvider));
        }
        let state = token()?;
        let nonce = token()?;
        let verifier = token()?;
        let url = oidc
            .authorize_url(
                &start.provider,
                Authorize {
                    state: &state,
                    nonce: &nonce,
                    challenge: &s256(&verifier),
                },
            )
            .await
            .map_err(|error| {
                tracing::warn!(%error, "cannot start a provider login");
                Error::Login(error.rejection())
            })?;
        let now = self.now();
        let mut tx = self.store.write().await?;
        tx.prune_logins(self.org, now).await?;
        if tx.logins_of_key(self.org, key).await? >= MAX_LOGINS_PER_KEY {
            return Err(Error::Login(LoginRejection::Limited));
        }
        tx.insert_login(
            self.org,
            &LoginRow {
                id: hash(&state),
                provider: start.provider.to_string(),
                nonce,
                verifier,
                device_key: *key,
                redirect: start.redirect.to_string(),
                app_state: start.state.as_str().to_owned(),
                app_challenge: start.challenge.as_str().to_owned(),
                created_at: now,
                expires_at: now.saturating_add(LOGIN_TTL),
                outcome: None,
            },
        )
        .await?;
        tx.commit().await?;
        tracing::info!(provider = %start.provider, "provider login started");
        self.count_fact(
            acequia_core::control::admin::Dataset::IdentitySignIns,
            (&start.provider.to_string(), ""),
            &[1],
        );
        Ok(LoginStarted {
            url,
            expires_in: u32::try_from(LOGIN_TTL.as_secs()).unwrap_or(u32::MAX),
            issuer: origin.to_owned(),
        })
    }

    /// Takes the provider's redirect: exchanges the code, records who the
    /// provider vouched for (or why not) and says where the browser goes.
    ///
    /// # Errors
    ///
    /// [`Error::Login`] when sign-in is unavailable, [`Error::Store`].
    pub async fn provider_callback(&self, query: &CallbackQuery) -> Result<CallbackOutcome, Error> {
        let (oidc, origin) = self.oidc()?;
        let Some(state) = query.state.as_deref() else {
            return Ok(CallbackOutcome::Unknown);
        };
        let id = hash(state);
        let mut tx = self.store.read().await?;
        let login = tx.waiting_login(self.org, &id).await?;
        tx.commit().await?;
        let Some(login) = login else {
            tracing::info!("provider callback for no waiting login");
            return Ok(CallbackOutcome::Unknown);
        };
        let now = self.now();
        let outcome = if login.expires_at < now {
            LoginOutcome::Failed(failure_text(LoginRejection::Expired))
        } else if let Some(error) = &query.error {
            // The provider's code only; its description is not logged.
            let error: String = error
                .chars()
                .take(64)
                .filter(char::is_ascii_graphic)
                .collect();
            tracing::info!(provider = %login.provider, %error, "provider refused the login");
            LoginOutcome::Failed(failure_text(LoginRejection::ProviderFailed))
        } else if let Some(code) = &query.code {
            let provider = login
                .provider
                .parse()
                .map_err(|_| Error::Login(LoginRejection::UnknownProvider))?;
            match oidc
                .exchange(&provider, code, &login.verifier, &login.nonce, now.0)
                .await
            {
                Ok(identity) => LoginOutcome::Identity {
                    issuer: identity.issuer,
                    subject: identity.subject,
                    display: identity.display,
                },
                Err(error) => {
                    tracing::warn!(%error, "provider login failed");
                    LoginOutcome::Failed(failure_text(error.rejection()))
                }
            }
        } else {
            LoginOutcome::Failed(failure_text(LoginRejection::ProviderFailed))
        };
        let code = token()?;
        let mut tx = self.store.write().await?;
        let answered = tx
            .answer_login(self.org, &id, &hash(&code), &outcome)
            .await?;
        tx.commit().await?;
        if !answered {
            return Ok(CallbackOutcome::Unknown);
        }
        let finished = matches!(outcome, LoginOutcome::Identity { .. });
        self.count_fact(
            acequia_core::control::admin::Dataset::IdentitySignIns,
            (&login.provider, ""),
            &[0, i64::from(finished), i64::from(!finished)],
        );
        let mut url =
            url::Url::parse(&login.redirect).map_err(|_| Error::Login(LoginRejection::Invalid))?;
        url.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &login.app_state)
            .append_pair("iss", origin);
        Ok(CallbackOutcome::App(url.into()))
    }

    /// Takes the login `proof` redeems for the session holding `key`, in
    /// `tx`: refused (and left in place) unless the key and the verifier
    /// match.
    async fn redeem_login(
        &self,
        tx: &mut Tx,
        key: &DevicePublicKey,
        proof: &LoginProof,
    ) -> Result<Vouched, Error> {
        let invalid = Error::Login(LoginRejection::Invalid);
        let login = tx
            .take_login(self.org, &hash(proof.code.as_str()))
            .await?
            .ok_or(Error::Login(LoginRejection::Invalid))?;
        let proven = constant_eq(login.device_key.as_bytes(), key.as_bytes())
            && constant_eq(
                s256(proof.verifier.as_str()).as_bytes(),
                login.app_challenge.as_bytes(),
            );
        if !proven {
            tracing::warn!("login code presented without its key or verifier");
            // The caller drops `tx`: the login stays for its rightful owner.
            return Err(invalid);
        }
        if login.expires_at < self.now() {
            return Err(Error::Login(LoginRejection::Expired));
        }
        match login.outcome {
            Some(LoginOutcome::Identity {
                issuer,
                subject,
                display,
            }) => Ok(Vouched {
                identity: ExternalIdentity {
                    provider: issuer,
                    subject,
                },
                display,
                provider: login.provider,
            }),
            Some(LoginOutcome::Failed(reason)) => Err(Error::Login(failure_from(&reason))),
            None => Err(Error::Login(LoginRejection::NotFinished)),
        }
    }

    /// Registers the device of the session holding `key` without an
    /// invite. A repeated registration with the same key and name answers
    /// with the existing one.
    ///
    /// # Errors
    ///
    /// [`Error::Login`] ([`LoginRejection::Closed`] when the mode does not
    /// allow it, [`LoginRejection::NoAccount`],
    /// [`LoginRejection::NotAllowed`] for a suspended person,
    /// [`LoginRejection::TooManyDevices`], and the login's own refusals),
    /// [`Error::DeviceNameTaken`], [`Error::DeviceKeyTaken`],
    /// [`Error::Store`].
    #[expect(
        clippy::too_many_lines,
        reason = "one registration, its account, approval and events in one transaction"
    )]
    pub async fn enroll(
        &self,
        key: &DevicePublicKey,
        request: &Enroll,
    ) -> Result<(Registration, Option<Dispatch>), Error> {
        if let EnrollVia::Open = request.via
            && self.enrollment.mode != EnrollmentMode::Open
        {
            return Err(Error::Login(LoginRejection::Closed));
        }
        let mut tx = self.directory_write().await?;
        if let Some(device) = tx.live_device_by_key(self.org, key).await? {
            return if device.name == request.name {
                Ok((self.registration(&device), None))
            } else {
                Err(Error::DeviceKeyTaken)
            };
        }
        if tx
            .live_device_by_name(self.org, &request.name)
            .await?
            .is_some()
        {
            return Err(Error::DeviceNameTaken(request.name.clone()));
        }
        let (owner, new_account, how) = match &request.via {
            EnrollVia::Open => (
                self.random_placeholder(&mut tx).await?,
                true,
                "open".to_owned(),
            ),
            EnrollVia::Login(proof) => {
                let vouched = self.redeem_login(&mut tx, key, proof).await?;
                match tx.user_by_identity(self.org, &vouched.identity).await? {
                    Some(user) => (user, false, vouched.provider),
                    None if self.enrollment.mode.creates_accounts() => {
                        let user = self.account_for(&mut tx, &vouched).await?;
                        (user, true, vouched.provider)
                    }
                    None => {
                        tracing::info!(provider = %vouched.provider, "login of an identity without an account refused");
                        return Err(Error::Login(LoginRejection::NoAccount));
                    }
                }
            }
        };
        owner.may_sign_in()?;
        if let Some(max) = self.enrollment.max_devices_per_user
            && tx.live_device_count(owner.id).await? >= max
        {
            return Err(Error::Login(LoginRejection::TooManyDevices));
        }
        let now = self.now();
        let device = Device {
            id: DeviceId::random(self.org).map_err(Error::Randomness)?,
            name: request.name.clone(),
            public_key: *key,
            owner: owner.id,
            groups: std::collections::BTreeSet::new(),
            created_at: now,
            revoked_at: None,
            pending: self.enrollment.approval,
            expired: false,
            suspended: false,
            invite: None,
        };
        match tx.insert_new_device(&device).await? {
            NewDevice::Inserted => {}
            NewDevice::NameTaken => return Err(Error::DeviceNameTaken(request.name.clone())),
            NewDevice::KeyTaken(_) => return Err(Error::DeviceKeyTaken),
        }
        tx.mark_enrolled(device.id, new_account).await?;
        let notice = if device.pending {
            let data = self.device_event(&mut tx, &device).await?;
            self.emit(
                &mut tx,
                acequia_core::control::admin::EventType::DevicePendingApproval,
                data,
            )
            .await?;
            Some(self.enrolled_awaiting(&mut tx, &device).await?)
        } else {
            if new_account {
                self.join_default_groups(&mut tx, owner.id).await?;
            }
            None
        };
        tx.audit(
            owner.id,
            "device.enroll",
            &format!(
                "{} {how}{}",
                device.id,
                if new_account { " new" } else { "" }
            ),
            now,
        )
        .await?;
        tx.commit().await?;
        tracing::info!(
            device = %device.id,
            owner = %owner.id,
            name = %device.name,
            how,
            new_account,
            pending = device.pending,
            "device enrolled"
        );
        Ok((self.registration(&device), notice))
    }

    /// Binds the identity of the login `proof` redeems to the owner of
    /// `device` (whose session holds `key`): a guest account becomes the
    /// identity's account, or merges into it when the identity already has
    /// one; a member without an identity is bound to it. Whoever it was, the
    /// device is proven to be theirs: its re-authentication period starts
    /// again and an expired device returns, the latter only for the person
    /// it already belonged to.
    ///
    /// # Errors
    ///
    /// [`Error::Login`] ([`LoginRejection::AlreadyLinked`] when the owner
    /// is bound to another identity, or the identity to another member;
    /// the login's own refusals), [`Error::UnknownDevice`],
    /// [`Error::Store`].
    pub async fn link_login(
        &self,
        device: DeviceId,
        key: &DevicePublicKey,
        proof: &LoginProof,
    ) -> Result<LoginLinked, Error> {
        let mut tx = self.directory_write().await?;
        let found = self.load_live_device(&mut tx, device).await?;
        let vouched = self.redeem_login(&mut tx, key, proof).await?;
        let owner = self.load_user(&mut tx, found.owner).await?;
        let holder = tx.user_by_identity(self.org, &vouched.identity).await?;
        owner.may_sign_in()?;
        holder.as_ref().map_or(Ok(()), User::may_sign_in)?;
        let known = matches!(
            &owner.kind,
            UserKind::Member { identity: Some(bound) } if *bound == vouched.identity
        );
        if found.expired && !known {
            // Whoever holds an expired device could make it theirs: only the
            // person it is known to belong to brings it back this way.
            return Err(Error::Login(LoginRejection::NoAccount));
        }
        tx.prove_device(device, self.now()).await?;
        let linked = match (&owner.kind, holder) {
            (
                UserKind::Member {
                    identity: Some(bound),
                },
                _,
            ) if *bound == vouched.identity => LoginLinked {
                owner: owner.id,
                claimed: false,
            },
            (UserKind::Member { identity: Some(_) }, _)
            | (UserKind::Member { identity: None }, Some(_)) => {
                return Err(Error::Login(LoginRejection::AlreadyLinked));
            }
            (UserKind::Member { identity: None }, None) => {
                let mut member = owner.clone();
                member.kind = UserKind::Member {
                    identity: Some(vouched.identity.clone()),
                };
                tx.update_user(&member).await?;
                LoginLinked {
                    owner: owner.id,
                    claimed: false,
                }
            }
            (UserKind::Placeholder, _) => {
                // In every mode: the invite that made the guest admitted
                // the person, the login only names them.
                let name = match &vouched.display {
                    Some(display) => self.free_name(&mut tx, display).await?,
                    None => None,
                };
                let survivor = self
                    .claim_in(
                        &mut tx,
                        owner.id,
                        ClaimTarget::Identity {
                            identity: vouched.identity.clone(),
                            name,
                        },
                    )
                    .await?;
                LoginLinked {
                    owner: survivor.id,
                    claimed: true,
                }
            }
        };
        tx.audit(
            linked.owner,
            if linked.claimed {
                "login.claim"
            } else if known {
                "device.prove"
            } else {
                "login.link"
            },
            &format!("{device} {} {}", vouched.provider, owner.id),
            self.now(),
        )
        .await?;
        if known {
            tx.commit().await?;
            tracing::info!(%device, owner = %linked.owner, provider = %vouched.provider, "device proven by its person");
            return Ok(linked);
        }
        let user = self.user_named(&mut tx, linked.owner).await?;
        let data = super::webhooks::EventData {
            by: Some(super::webhooks::By {
                kind: "user".to_owned(),
                id: user.id.clone(),
                name: user.name.clone(),
            }),
            user: Some(user),
            ..super::webhooks::EventData::default()
        };
        self.emit(
            &mut tx,
            acequia_core::control::admin::EventType::UserLinked,
            data,
        )
        .await?;
        tx.commit().await?;
        tracing::info!(%device, owner = %linked.owner, claimed = linked.claimed, provider = %vouched.provider, "identity linked");
        Ok(linked)
    }

    /// A new account for an identity: named after its display name.
    async fn account_for(&self, tx: &mut Tx, vouched: &Vouched) -> Result<User, Error> {
        let name = match &vouched.display {
            Some(display) => self.free_name(tx, display).await?,
            None => None,
        };
        let name = match name {
            Some(name) => name,
            None => self
                .free_name(tx, "user")
                .await?
                .expect("invariant: `user` is a valid user name"),
        };
        self.insert_user(
            tx,
            name,
            UserKind::Member {
                identity: Some(vouched.identity.clone()),
            },
            false,
        )
        .await
    }

    /// Adds `user` to the configured default groups that exist.
    pub(super) async fn join_default_groups(&self, tx: &mut Tx, user: UserId) -> Result<(), Error> {
        for name in &self.enrollment.default_groups {
            if let Some(group) = tx.group_by_name(self.org, name).await? {
                if self.group_is_managed(tx, group.id).await? {
                    continue;
                }
                tx.add_user_group(user, group.id).await?;
            } else {
                tracing::warn!(group = %name, "default group does not exist; skipped");
            }
        }
        Ok(())
    }

    /// Who hears that an enrolled `device` waits: people admins and owners,
    /// only owners when its owner holds a role.
    async fn enrolled_awaiting(&self, tx: &mut Tx, device: &Device) -> Result<Dispatch, Error> {
        let role = if tx.roles_of(device.owner).await?.is_empty() {
            Role::PeopleAdmin
        } else {
            Role::Owner
        };
        Ok(Dispatch {
            audience: Audience::Approvers { role, except: None },
            notice: Notice::Admin(AdminEvent::DeviceAwaitingApproval {
                device: device.id,
                name: device.name.clone(),
                owner: device.owner,
            }),
        })
    }
}
