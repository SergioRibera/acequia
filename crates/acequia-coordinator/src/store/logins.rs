//! Provider logins in progress and devices that joined without an invite.

use acequia_core::{DeviceId, DevicePublicKey, OrgId};
use sqlx::any::AnyRow;

use super::{RowExt as _, StoreError, Tx, flag, local_blob, org_blob};
use crate::model::Timestamp;

/// Columns of a [`LoginRow`], as a literal for `concat!`.
macro_rules! login_columns {
    () => {
        "id, provider, nonce, verifier, device_key, redirect, app_state, app_challenge, \
         created_at, expires_at, code, issuer, subject, display, failure"
    };
}

/// A provider login, from the start to the redemption of its code.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LoginRow {
    /// BLAKE3 of the state sent to the provider.
    pub(crate) id: [u8; 32],
    pub(crate) provider: String,
    pub(crate) nonce: String,
    pub(crate) verifier: String,
    pub(crate) device_key: DevicePublicKey,
    pub(crate) redirect: String,
    pub(crate) app_state: String,
    pub(crate) app_challenge: String,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    /// What the provider's answer gave, once it came.
    pub(crate) outcome: Option<LoginOutcome>,
}

impl std::fmt::Debug for LoginRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRow")
            .field("provider", &self.provider)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What the provider's answer gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LoginOutcome {
    /// The provider vouched for this account.
    Identity {
        issuer: String,
        subject: String,
        /// A name for a new account (preferred username, name or email).
        display: Option<String>,
    },
    /// Refused; the text is a [`acequia_core::control::LoginRejection`]
    /// variant name.
    Failed(String),
}

impl Tx {
    pub(crate) async fn insert_login(
        &mut self,
        org: OrgId,
        login: &LoginRow,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO logins (org, id, provider, nonce, verifier, device_key, redirect, \
             app_state, app_challenge, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(org_blob(org))
        .bind(login.id.as_slice())
        .bind(login.provider.as_str())
        .bind(login.nonce.as_str())
        .bind(login.verifier.as_str())
        .bind(login.device_key.as_bytes().as_slice())
        .bind(login.redirect.as_str())
        .bind(login.app_state.as_str())
        .bind(login.app_challenge.as_str())
        .bind(login.created_at.0)
        .bind(login.expires_at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("start a login"))?;
        Ok(())
    }

    /// The login whose provider state hashes to `id`, still waiting for the
    /// provider.
    pub(crate) async fn waiting_login(
        &mut self,
        org: OrgId,
        id: &[u8; 32],
    ) -> Result<Option<LoginRow>, StoreError> {
        let row = sqlx::query(concat!(
            "SELECT ",
            login_columns!(),
            " FROM logins WHERE org = $1 AND id = $2 AND code IS NULL"
        ))
        .bind(org_blob(org))
        .bind(id.as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a login"))?;
        row.as_ref().map(login_row).transpose()
    }

    /// Records the provider's answer and the hash of the code handed to
    /// the app; `false` when the login was answered already.
    pub(crate) async fn answer_login(
        &mut self,
        org: OrgId,
        id: &[u8; 32],
        code: &[u8; 32],
        outcome: &LoginOutcome,
    ) -> Result<bool, StoreError> {
        let (issuer, subject, display, failure) = match outcome {
            LoginOutcome::Identity {
                issuer,
                subject,
                display,
            } => (
                Some(issuer.as_str()),
                Some(subject.as_str()),
                display.as_deref(),
                None,
            ),
            LoginOutcome::Failed(reason) => (None, None, None, Some(reason.as_str())),
        };
        let done = sqlx::query(
            "UPDATE logins SET code = $3, issuer = $4, subject = $5, display = $6, failure = $7 \
             WHERE org = $1 AND id = $2 AND code IS NULL",
        )
        .bind(org_blob(org))
        .bind(id.as_slice())
        .bind(code.as_slice())
        .bind(issuer)
        .bind(subject)
        .bind(display)
        .bind(failure)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("answer a login"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Takes the login whose code hashes to `code`: read and deleted, so a
    /// code is redeemed once.
    pub(crate) async fn take_login(
        &mut self,
        org: OrgId,
        code: &[u8; 32],
    ) -> Result<Option<LoginRow>, StoreError> {
        let row = sqlx::query(concat!(
            "DELETE FROM logins WHERE org = $1 AND code = $2 RETURNING ",
            login_columns!()
        ))
        .bind(org_blob(org))
        .bind(code.as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("take a login"))?;
        row.as_ref().map(login_row).transpose()
    }

    /// Logins started by `key` and not redeemed yet.
    pub(crate) async fn logins_of_key(
        &mut self,
        org: OrgId,
        key: &DevicePublicKey,
    ) -> Result<u32, StoreError> {
        let row =
            sqlx::query("SELECT COUNT(*) AS n FROM logins WHERE org = $1 AND device_key = $2")
                .bind(org_blob(org))
                .bind(key.as_bytes().as_slice())
                .fetch_one(&mut *self.inner)
                .await
                .map_err(StoreError::query("count logins"))?;
        super::count(row.get_int("n")?, "login count")
    }

    /// Deletes logins that expired before `now`.
    pub(crate) async fn prune_logins(
        &mut self,
        org: OrgId,
        now: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM logins WHERE org = $1 AND expires_at < $2")
            .bind(org_blob(org))
            .bind(now.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune logins"))?;
        Ok(done.rows_affected())
    }

    /// Marks `device` as registered without an invite.
    pub(crate) async fn mark_enrolled(
        &mut self,
        device: DeviceId,
        new_account: bool,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO enrolled_devices (org, device_id, new_account) VALUES ($1, $2, $3)",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(flag(new_account))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("mark a device as enrolled"))?;
        Ok(())
    }

    /// Whether `device` registered without an invite, and whether that
    /// created its owner's account.
    pub(crate) async fn enrolled(&mut self, device: DeviceId) -> Result<Option<bool>, StoreError> {
        let row = sqlx::query(
            "SELECT new_account FROM enrolled_devices WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a device's enrollment"))?;
        row.map(|row| row.get_flag("new_account")).transpose()
    }
}

fn login_row(row: &AnyRow) -> Result<LoginRow, StoreError> {
    let outcome = match (
        row.get_opt_blob("code")?,
        row.get_opt_text("issuer")?,
        row.get_opt_text("subject")?,
        row.get_opt_text("failure")?,
    ) {
        (None, _, _, _) => None,
        (Some(_), Some(issuer), Some(subject), None) => Some(LoginOutcome::Identity {
            issuer,
            subject,
            display: row.get_opt_text("display")?,
        }),
        (Some(_), None, None, Some(reason)) => Some(LoginOutcome::Failed(reason)),
        (Some(_), _, _, _) => {
            return Err(StoreError::corrupt("login", "inconsistent outcome columns"));
        }
    };
    Ok(LoginRow {
        id: row.get_bytes("id")?,
        provider: row.get_text("provider")?,
        nonce: row.get_text("nonce")?,
        verifier: row.get_text("verifier")?,
        device_key: DevicePublicKey::from(row.get_bytes::<32>("device_key")?),
        redirect: row.get_text("redirect")?,
        app_state: row.get_text("app_state")?,
        app_challenge: row.get_text("app_challenge")?,
        created_at: row.get_time("created_at")?,
        expires_at: row.get_time("expires_at")?,
        outcome,
    })
}
