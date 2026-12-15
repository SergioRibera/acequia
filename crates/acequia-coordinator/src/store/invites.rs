//! Invites. Only the verifier of each code's secret is stored.

use acequia_core::{InviteId, InviteVerifier, OrgId, UserId};
use sqlx::any::AnyRow;

use super::{RowExt as _, StoreError, Tx, count, local_blob, org_blob};
use crate::model::{Invite, InviteTarget, Timestamp};

impl Tx {
    pub(crate) async fn insert_invite(
        &mut self,
        invite: &Invite,
        verifier: &InviteVerifier,
        created_by: Option<UserId>,
    ) -> Result<(), StoreError> {
        let user = match invite.target {
            InviteTarget::User(user) => Some(local_blob(user)),
            InviteTarget::RandomPlaceholder => None,
        };
        sqlx::query(
            "INSERT INTO invites \
             (org, id, verifier, user_id, max_uses, uses, expires_at, revoked_at, created_at, \
             created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(org_blob(invite.id.org()))
        .bind(local_blob(invite.id))
        .bind(verifier.as_bytes().as_slice())
        .bind(user)
        .bind(invite.max_uses.map(i64::from))
        .bind(i64::from(invite.uses))
        .bind(invite.expires_at.0)
        .bind(invite.revoked_at.map(|time| time.0))
        .bind(invite.created_at.0)
        .bind(created_by.map(local_blob))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create an invite"))?;
        Ok(())
    }

    /// Who created the invite; `None` for the server operator.
    pub(crate) async fn invite_creator(
        &mut self,
        id: InviteId,
    ) -> Result<Option<UserId>, StoreError> {
        let row = sqlx::query("SELECT created_by FROM invites WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read who created an invite"))?;
        let Some(blob) = row
            .map(|row| row.get_opt_blob("created_by"))
            .transpose()?
            .flatten()
        else {
            return Ok(None);
        };
        let local = <[u8; 16]>::try_from(blob.as_slice())
            .map_err(|_| StoreError::corrupt("invite creator", "not a 16-byte id"))?;
        Ok(Some(UserId::new(id.org(), local.into())))
    }

    /// The invite and its stored verifier.
    pub(crate) async fn invite(
        &mut self,
        id: InviteId,
    ) -> Result<Option<(Invite, InviteVerifier)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, verifier, user_id, max_uses, uses, expires_at, revoked_at, created_at \
             FROM invites WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an invite"))?;
        row.map(|row| {
            let verifier = InviteVerifier::from(row.get_bytes::<32>("verifier")?);
            Ok((invite_from_row(id.org(), &row)?, verifier))
        })
        .transpose()
    }

    /// Every invite, newest first.
    pub(crate) async fn invites(&mut self, org: OrgId) -> Result<Vec<Invite>, StoreError> {
        sqlx::query(
            "SELECT id, user_id, max_uses, uses, expires_at, revoked_at, created_at \
             FROM invites WHERE org = $1 ORDER BY created_at DESC, id",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list invites"))?
        .iter()
        .map(|row| invite_from_row(org, row))
        .collect()
    }

    pub(crate) async fn revoke_invite(
        &mut self,
        id: InviteId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE invites SET revoked_at = $3 \
             WHERE org = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("revoke an invite"))?;
        Ok(())
    }

    /// Takes one use of an invite that is unrevoked, unexpired at `now` and
    /// has uses left; `false` when it is not redeemable. The condition and
    /// the increment are one statement, so concurrent redemptions on other
    /// replicas cannot overdraw it.
    pub(crate) async fn take_invite_use(
        &mut self,
        id: InviteId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE invites SET uses = uses + 1 \
             WHERE org = $1 AND id = $2 AND revoked_at IS NULL AND expires_at > $3 \
             AND (max_uses IS NULL OR uses < max_uses)",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("redeem an invite"))?;
        Ok(done.rows_affected() == 1)
    }
}

fn invite_from_row(org: OrgId, row: &AnyRow) -> Result<Invite, StoreError> {
    let target = match row.get_opt_blob("user_id")? {
        Some(user) => {
            let local = <[u8; 16]>::try_from(user.as_slice())
                .map_err(|_| StoreError::corrupt("invite user", "not a 16-byte id"))?;
            InviteTarget::User(acequia_core::UserId::new(org, local.into()))
        }
        None => InviteTarget::RandomPlaceholder,
    };
    Ok(Invite {
        id: row.get_id(org, "id")?,
        target,
        max_uses: row
            .get_opt_int("max_uses")?
            .map(|max| count(max, "invite max uses"))
            .transpose()?,
        uses: count(row.get_int("uses")?, "invite uses")?,
        expires_at: row.get_time("expires_at")?,
        revoked_at: row.get_opt_time("revoked_at")?,
        created_at: row.get_time("created_at")?,
    })
}
