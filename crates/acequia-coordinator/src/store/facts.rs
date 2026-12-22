//! What the analytics snapshots and rollups read from the directory
//! database (docs/analytics.md §3.5 to §3.9): rows of one UTC day of
//! invitations, registrations, requests, audit rows, API calls, webhook
//! deliveries, tokens and policy versions, and the state of devices,
//! people and posture now. Only ids, kinds, flags and times leave here:
//! no name, note, reason, address or secret.

use acequia_core::{OrgId, UserId};

use super::{RowExt as _, StoreError, Tx, org_blob};

/// An invitation created or revoked in a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InviteFact {
    /// `person`, `placeholder` or `guest`.
    pub(crate) kind: &'static str,
    pub(crate) created_at: i64,
    pub(crate) revoked_at: Option<i64>,
    pub(crate) groups: bool,
    pub(crate) approval: bool,
    pub(crate) by_token: bool,
}

/// A device registered in a day, or decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceFact {
    /// The device's local id.
    pub(crate) local: [u8; 16],
    /// The device, as audit subjects name it.
    pub(crate) name: String,
    pub(crate) owner: [u8; 16],
    pub(crate) created_at: i64,
    pub(crate) revoked_at: Option<i64>,
    pub(crate) pending: bool,
    /// The kind of the invitation it was registered with, if any.
    pub(crate) invite: Option<&'static str>,
    /// Whether that invitation required approval.
    pub(crate) approval_invite: bool,
}

/// One audit row: its action, subject and time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditFact {
    pub(crate) action: String,
    pub(crate) subject: String,
    pub(crate) at: i64,
}

/// A change request created or decided in a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestFact {
    pub(crate) role: String,
    pub(crate) status: String,
    pub(crate) created_at: i64,
    pub(crate) decided_at: Option<i64>,
}

/// API calls of one token, route and status in a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApiCallFact {
    pub(crate) token: [u8; 16],
    pub(crate) route: String,
    pub(crate) status: i64,
    pub(crate) calls: i64,
}

/// Webhook deliveries of one webhook, event type and state in a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeliveryFact {
    pub(crate) webhook: [u8; 16],
    pub(crate) event_type: String,
    pub(crate) state: String,
    pub(crate) attempt: i64,
    pub(crate) duration_ms: i64,
}

/// A token's times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TokenFact {
    pub(crate) created_at: i64,
    pub(crate) claimed_at: Option<i64>,
    pub(crate) revoked_at: Option<i64>,
    pub(crate) expires_at: Option<i64>,
    pub(crate) never_expires: bool,
}

/// A policy version of a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VersionFact {
    pub(crate) subject: Option<String>,
    pub(crate) approved: bool,
    pub(crate) by_token: bool,
}

/// A person now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersonFact {
    pub(crate) id: UserId,
    pub(crate) placeholder: bool,
    pub(crate) linked: bool,
}

fn local(bytes: &[u8]) -> [u8; 16] {
    <[u8; 16]>::try_from(bytes).unwrap_or([0; 16])
}

fn invite_kind(user: Option<&[u8]>, placeholder: Option<bool>) -> &'static str {
    match (user, placeholder) {
        (None, _) => "guest",
        (Some(_), Some(true)) => "placeholder",
        (Some(_), _) => "person",
    }
}

impl Tx {
    /// Invitations created or revoked in `[from, to)`.
    pub(crate) async fn invite_facts(
        &mut self,
        org: OrgId,
        from: i64,
        to: i64,
    ) -> Result<Vec<InviteFact>, StoreError> {
        let rows = sqlx::query(
            "SELECT i.user_id, u.placeholder, i.approval, i.created_by_token, i.created_at, \
             i.revoked_at, (SELECT COUNT(*) FROM invite_groups g \
             WHERE g.org = i.org AND g.invite_id = i.id) AS group_count \
             FROM invites i LEFT JOIN users u ON u.org = i.org AND u.id = i.user_id \
             WHERE i.org = $1 AND ((i.created_at >= $2 AND i.created_at < $3) \
             OR (i.revoked_at >= $2 AND i.revoked_at < $3))",
        )
        .bind(org_blob(org))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read invitations for analytics"))?;
        rows.iter()
            .map(|row| {
                let user = row.get_opt_blob("user_id")?;
                let placeholder = row.get_opt_int("placeholder")?.map(|flag| flag != 0);
                Ok(InviteFact {
                    kind: invite_kind(user.as_deref(), placeholder),
                    created_at: row.get_int("created_at")?,
                    revoked_at: row.get_opt_int("revoked_at")?,
                    groups: row.get_int("group_count")? > 0,
                    approval: row.get_int("approval")? > 0,
                    by_token: row.get_opt_blob("created_by_token")?.is_some(),
                })
            })
            .collect()
    }

    /// Every device of the organization with how it was registered.
    pub(crate) async fn device_facts(&mut self, org: OrgId) -> Result<Vec<DeviceFact>, StoreError> {
        let rows = sqlx::query(
            "SELECT d.id, d.owner, d.created_at, d.revoked_at, d.pending, d.invite, \
             i.user_id AS invite_user, i.approval AS invite_approval, u.placeholder \
             FROM devices d \
             LEFT JOIN invites i ON i.org = d.org AND i.id = d.invite \
             LEFT JOIN users u ON u.org = i.org AND u.id = i.user_id \
             WHERE d.org = $1",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read devices for analytics"))?;
        rows.iter()
            .map(|row| {
                let id = local(&row.get_blob("id")?);
                let invite = row.get_opt_blob("invite")?.map(|_| {
                    let user = row.get_opt_blob("invite_user").ok().flatten();
                    let placeholder = row
                        .get_opt_int("placeholder")
                        .ok()
                        .flatten()
                        .map(|flag| flag != 0);
                    invite_kind(user.as_deref(), placeholder)
                });
                Ok(DeviceFact {
                    local: id,
                    name: acequia_core::DeviceId::new(org, acequia_core::LocalId::from(id))
                        .to_string(),
                    owner: local(&row.get_blob("owner")?),
                    created_at: row.get_int("created_at")?,
                    revoked_at: row.get_opt_int("revoked_at")?,
                    pending: row.get_flag("pending")?,
                    invite,
                    approval_invite: row.get_opt_int("invite_approval")?.unwrap_or(0) > 0,
                })
            })
            .collect()
    }

    /// Audit rows of `[from, to)`.
    pub(crate) async fn audit_facts(
        &mut self,
        org: OrgId,
        from: i64,
        to: i64,
    ) -> Result<Vec<AuditFact>, StoreError> {
        sqlx::query(
            "SELECT action, subject, at FROM admin_audit WHERE org = $1 AND at >= $2 AND at < $3",
        )
        .bind(org_blob(org))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read audit rows for analytics"))?
        .iter()
        .map(|row| {
            Ok(AuditFact {
                action: row.get_text("action")?,
                subject: row.get_text("subject")?,
                at: row.get_int("at")?,
            })
        })
        .collect()
    }

    /// Change requests created or decided in `[from, to)`.
    pub(crate) async fn request_facts(
        &mut self,
        org: OrgId,
        from: i64,
        to: i64,
    ) -> Result<Vec<RequestFact>, StoreError> {
        sqlx::query(
            "SELECT role, status, created_at, decided_at FROM change_requests WHERE org = $1 \
             AND ((created_at >= $2 AND created_at < $3) \
             OR (decided_at >= $2 AND decided_at < $3))",
        )
        .bind(org_blob(org))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read change requests for analytics"))?
        .iter()
        .map(|row| {
            Ok(RequestFact {
                role: row.get_text("role")?,
                status: row.get_text("status")?,
                created_at: row.get_int("created_at")?,
                decided_at: row.get_opt_int("decided_at")?,
            })
        })
        .collect()
    }

    /// API calls of `[from, to)` per token, route and status.
    pub(crate) async fn api_call_facts(
        &mut self,
        org: OrgId,
        from: i64,
        to: i64,
    ) -> Result<Vec<ApiCallFact>, StoreError> {
        sqlx::query(
            "SELECT token, route, status, COUNT(*) AS calls FROM api_token_activity \
             WHERE org = $1 AND at >= $2 AND at < $3 GROUP BY token, route, status",
        )
        .bind(org_blob(org))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read API calls for analytics"))?
        .iter()
        .map(|row| {
            Ok(ApiCallFact {
                token: local(&row.get_blob("token")?),
                route: row.get_text("route")?,
                status: row.get_int("status")?,
                calls: row.get_int("calls")?,
            })
        })
        .collect()
    }

    /// Webhook deliveries last attempted (or made) in `[from, to)`.
    pub(crate) async fn delivery_facts(
        &mut self,
        org: OrgId,
        from: i64,
        to: i64,
    ) -> Result<Vec<DeliveryFact>, StoreError> {
        sqlx::query(
            "SELECT d.webhook, e.type, d.state, d.attempt, d.duration_ms \
             FROM webhook_deliveries d \
             JOIN webhook_events e ON e.org = d.org AND e.id = d.event \
             WHERE d.org = $1 AND COALESCE(d.updated_at, d.created_at) >= $2 \
             AND COALESCE(d.updated_at, d.created_at) < $3",
        )
        .bind(org_blob(org))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read webhook deliveries for analytics"))?
        .iter()
        .map(|row| {
            Ok(DeliveryFact {
                webhook: local(&row.get_blob("webhook")?),
                event_type: row.get_text("type")?,
                state: row.get_text("state")?,
                attempt: row.get_int("attempt")?,
                duration_ms: row.get_opt_int("duration_ms")?.unwrap_or(0),
            })
        })
        .collect()
    }

    /// Every token's times.
    pub(crate) async fn token_facts(&mut self, org: OrgId) -> Result<Vec<TokenFact>, StoreError> {
        sqlx::query(
            "SELECT created_at, claimed_at, revoked_at, expires_at, lifetime_days \
             FROM api_tokens WHERE org = $1",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read tokens for analytics"))?
        .iter()
        .map(|row| {
            Ok(TokenFact {
                created_at: row.get_int("created_at")?,
                claimed_at: row.get_opt_int("claimed_at")?,
                revoked_at: row.get_opt_int("revoked_at")?,
                expires_at: row.get_opt_int("expires_at")?,
                never_expires: row.get_int("lifetime_days")? == 0,
            })
        })
        .collect()
    }

    /// Policy versions saved in `[from, to)`.
    pub(crate) async fn version_facts(
        &mut self,
        org: OrgId,
        from: i64,
        to: i64,
    ) -> Result<Vec<VersionFact>, StoreError> {
        sqlx::query(
            "SELECT subject, approver, author_token FROM policies \
             WHERE org = $1 AND created_at >= $2 AND created_at < $3",
        )
        .bind(org_blob(org))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read policy versions for analytics"))?
        .iter()
        .map(|row| {
            Ok(VersionFact {
                subject: row.get_opt_text("subject")?,
                approved: row.get_opt_blob("approver")?.is_some(),
                by_token: row.get_opt_blob("author_token")?.is_some(),
            })
        })
        .collect()
    }

    /// Every person of the organization.
    pub(crate) async fn person_facts(&mut self, org: OrgId) -> Result<Vec<PersonFact>, StoreError> {
        sqlx::query("SELECT id, placeholder, provider FROM users WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read people for analytics"))?
            .iter()
            .map(|row| {
                Ok(PersonFact {
                    id: row.get_id(org, "id")?,
                    placeholder: row.get_flag("placeholder")?,
                    linked: row.get_opt_text("provider")?.is_some(),
                })
            })
            .collect()
    }

    /// Every device's posture class and when its report arrived.
    pub(crate) async fn posture_facts(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<([u8; 16], String, i64)>, StoreError> {
        sqlx::query("SELECT device_id, class, received_at FROM device_posture WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read posture for analytics"))?
            .iter()
            .map(|row| {
                Ok((
                    local(&row.get_blob("device_id")?),
                    row.get_text("class")?,
                    row.get_int("received_at")?,
                ))
            })
            .collect()
    }

    /// How old a posture report may be before it counts as stale, seconds.
    pub(crate) async fn posture_stale_secs(&mut self, org: OrgId) -> Result<i64, StoreError> {
        sqlx::query("SELECT posture_stale_secs FROM orgs WHERE id = $1")
            .bind(org_blob(org))
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the posture staleness"))?
            .get_int("posture_stale_secs")
    }
}
