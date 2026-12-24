//! Rewriting what tables say about a person who is erased, and removing
//! what only concerned them.

use acequia_core::control::admin::Change;
use acequia_core::{DeviceId, OrgId, UserId};

use super::admin::{decode, encode};
use super::{Backend, RowExt as _, Store, StoreError, Tx, local_blob, org_blob};
use crate::model::{ExternalIdentity, Timestamp};

/// A column of free text, where an administrator or another system may
/// have written anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TextColumn {
    table: &'static str,
    column: &'static str,
    /// Narrows the rows, for columns that are history except in the newest
    /// row.
    only: &'static str,
}

const fn column(table: &'static str, column: &'static str) -> TextColumn {
    TextColumn {
        table,
        column,
        only: "",
    }
}

impl TextColumn {
    pub(crate) const AUDIT_SUBJECT: Self = column("admin_audit", "subject");
    pub(crate) const EVENT_DATA: Self = column("webhook_events", "data");
    /// Records of what happened, whose text is rewritten.
    pub(crate) const RECORDS: [Self; 13] = [
        column("policies", "note"),
        column("policies", "summary"),
        column("change_requests", "note"),
        column("change_requests", "summary"),
        column("change_requests", "reason"),
        column("asks", "note"),
        column("asks", "reason"),
        column("webhook_deliveries", "excerpt"),
        column("api_tokens", "reason"),
        column("invites", "external_ref"),
        column("scim_events", "subject"),
        column("scim_events", "detail"),
        Self {
            only: "AND version < (SELECT MAX(newest.version) FROM analytics_settings newest \
                   WHERE newest.org = $1)",
            ..column("analytics_settings", "purpose")
        },
    ];
    /// Names and descriptions in use, which administrators edit: what each
    /// is, and where. API tokens, webhooks and exit nodes have some too,
    /// and leave with the person who made or owns them.
    pub(crate) const IN_USE: [(&'static str, Self); 9] = [
        ("group", column("groups", "name")),
        ("directory group", column("scim_groups", "display_name")),
        ("DNS profile", column("dns_profiles", "name")),
        ("DNS rule", column("dns_rules", "name")),
        ("block list", column("dns_lists", "name")),
        ("block list reason", column("dns_lists", "reason")),
        ("block list file", column("dns_lists", "file_name")),
        ("analytics alert", column("analytics_alerts", "name")),
        (
            "analytics purpose",
            Self {
                only: "AND version = (SELECT MAX(newest.version) FROM analytics_settings newest \
                       WHERE newest.org = $1)",
                ..column("analytics_settings", "purpose")
            },
        ),
    ];
}

/// The stored changes of a table, as the admin protocol encodes them.
const CHANGES: [(&str, &str); 3] = [
    ("policies", "change"),
    ("policies", "inverse"),
    ("change_requests", "change"),
];

impl Tx {
    /// The different values of a text column.
    pub(crate) async fn texts(
        &mut self,
        org: OrgId,
        from: TextColumn,
    ) -> Result<Vec<String>, StoreError> {
        let TextColumn {
            table,
            column,
            only,
        } = from;
        // Names come from the constants above, never from input.
        let sql = sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT {column} AS v FROM {table} \
             WHERE org = $1 AND {column} IS NOT NULL {only}"
        ));
        sqlx::query(sql)
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read what names a person"))?
            .iter()
            .map(|row| row.get_text("v"))
            .collect()
    }

    /// Replaces each value of a text column with what `rewrite` makes of
    /// it; how many rows changed.
    pub(crate) async fn rewrite_texts(
        &mut self,
        org: OrgId,
        within: TextColumn,
        mut rewrite: impl FnMut(&str) -> Option<String>,
    ) -> Result<u64, StoreError> {
        let mut changed = 0;
        for old in self.texts(org, within).await? {
            let Some(new) = rewrite(&old) else { continue };
            let TextColumn {
                table,
                column,
                only,
            } = within;
            let sql = sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET {column} = $2 WHERE org = $1 AND {column} = $3 {only}"
            ));
            changed += sqlx::query(sql)
                .bind(org_blob(org))
                .bind(new)
                .bind(old)
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("rewrite what names a person"))?
                .rows_affected();
        }
        Ok(changed)
    }

    /// Replaces the changes stored with versions and requests with what
    /// `rewrite` makes of them; how many rows changed.
    pub(crate) async fn rewrite_changes(
        &mut self,
        org: OrgId,
        mut rewrite: impl FnMut(&mut Change) -> bool,
    ) -> Result<u64, StoreError> {
        let mut changed = 0;
        for (table, column) in CHANGES {
            let select = sqlx::AssertSqlSafe(format!(
                "SELECT DISTINCT {column} AS v FROM {table} \
                 WHERE org = $1 AND {column} IS NOT NULL"
            ));
            let rows = sqlx::query(select)
                .bind(org_blob(org))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("read stored changes"))?;
            for row in &rows {
                let old = row.get_blob("v")?;
                let mut change = decode(&old, org, "stored change")?;
                if !rewrite(&mut change) {
                    continue;
                }
                let update = sqlx::AssertSqlSafe(format!(
                    "UPDATE {table} SET {column} = $2 WHERE org = $1 AND {column} = $3"
                ));
                changed += sqlx::query(update)
                    .bind(org_blob(org))
                    .bind(encode(&change, org, "change")?)
                    .bind(old)
                    .execute(&mut *self.inner)
                    .await
                    .map_err(StoreError::query("rewrite stored changes"))?
                    .rows_affected();
            }
        }
        Ok(changed)
    }

    /// Replaces the text of every policy version but the newest with what
    /// `rewrite` makes of it, one at a time: a text may be large.
    pub(crate) async fn rewrite_old_policies(
        &mut self,
        org: OrgId,
        mut rewrite: impl FnMut(&str) -> Option<String>,
    ) -> Result<u64, StoreError> {
        let versions = sqlx::query(
            "SELECT version FROM policies WHERE org = $1 \
             AND version < (SELECT MAX(newest.version) FROM policies newest WHERE newest.org = $1)",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list policy versions"))?;
        let mut changed = 0;
        for row in &versions {
            let version = row.get_int("version")?;
            let source = sqlx::query("SELECT source FROM policies WHERE org = $1 AND version = $2")
                .bind(org_blob(org))
                .bind(version)
                .fetch_one(&mut *self.inner)
                .await
                .map_err(StoreError::query("read a policy version"))?
                .get_text("source")?;
            let Some(new) = rewrite(&source) else {
                continue;
            };
            sqlx::query("UPDATE policies SET source = $3 WHERE org = $1 AND version = $2")
                .bind(org_blob(org))
                .bind(version)
                .bind(new)
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("rewrite a policy version"))?;
            changed += 1;
        }
        Ok(changed)
    }

    /// Subjects of the audit entries that rename a person or a device:
    /// `<id> <name>`.
    pub(crate) async fn audit_names(
        &mut self,
        org: OrgId,
    ) -> Result<std::collections::HashSet<String>, StoreError> {
        sqlx::query(
            "SELECT DISTINCT subject FROM admin_audit WHERE org = $1 \
             AND action IN ('user.rename', 'device.rename')",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read audit entries"))?
        .iter()
        .map(|row| row.get_text("subject"))
        .collect()
    }

    /// Subjects of the audit entries `action` made at `at`.
    pub(crate) async fn audit_subjects_at(
        &mut self,
        org: OrgId,
        action: &str,
        at: Timestamp,
    ) -> Result<Vec<String>, StoreError> {
        sqlx::query("SELECT subject FROM admin_audit WHERE org = $1 AND action = $2 AND at = $3")
            .bind(org_blob(org))
            .bind(action)
            .bind(at.0)
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read audit entries"))?
            .iter()
            .map(|row| row.get_text("subject"))
            .collect()
    }

    /// Deletes what the tokens `user` created did, and their idempotency
    /// keys: they hold the addresses the tokens were used from.
    pub(crate) async fn delete_token_traces(&mut self, user: UserId) -> Result<u64, StoreError> {
        let mut deleted = 0;
        for sql in [
            "DELETE FROM api_token_activity WHERE org = $1 AND token IN \
             (SELECT id FROM api_tokens WHERE org = $1 AND created_by = $2)",
            "DELETE FROM api_idempotency WHERE org = $1 AND token IN \
             (SELECT id FROM api_tokens WHERE org = $1 AND created_by = $2)",
        ] {
            deleted += sqlx::query(sql)
                .bind(org_blob(user.org()))
                .bind(local_blob(user))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("delete what a person's tokens did"))?
                .rows_affected();
        }
        Ok(deleted)
    }

    /// The sign-ins under way of `user`'s devices and identity: provider,
    /// subject, name and start.
    pub(crate) async fn logins_of(
        &mut self,
        user: UserId,
        identity: Option<&ExternalIdentity>,
    ) -> Result<Vec<(String, Option<String>, Option<String>, Timestamp)>, StoreError> {
        sqlx::query(
            "SELECT provider, subject, display, created_at FROM logins \
             WHERE org = $1 AND (device_key IN \
             (SELECT public_key FROM devices WHERE org = $1 AND owner = $2) \
             OR (provider = $3 AND subject = $4)) ORDER BY created_at",
        )
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .bind(identity.map(|identity| identity.provider.clone()))
        .bind(identity.map(|identity| identity.subject.clone()))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a person's sign-ins"))?
        .iter()
        .map(|row| {
            Ok((
                row.get_text("provider")?,
                row.get_opt_text("subject")?,
                row.get_opt_text("display")?,
                row.get_time("created_at")?,
            ))
        })
        .collect()
    }

    /// Deletes the sign-ins under way of `user`'s devices and identity.
    pub(crate) async fn delete_logins_of(
        &mut self,
        user: UserId,
        identity: Option<&ExternalIdentity>,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "DELETE FROM logins WHERE org = $1 AND (device_key IN \
             (SELECT public_key FROM devices WHERE org = $1 AND owner = $2) \
             OR (provider = $3 AND subject = $4))",
        )
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .bind(identity.map(|identity| identity.provider.clone()))
        .bind(identity.map(|identity| identity.subject.clone()))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("delete a person's sign-ins"))?;
        Ok(done.rows_affected())
    }

    /// Requests `user` made, which leave with the account.
    pub(crate) async fn requests_by(&mut self, user: UserId) -> Result<u64, StoreError> {
        let count =
            sqlx::query("SELECT COUNT(*) AS n FROM change_requests WHERE org = $1 AND author = $2")
                .bind(org_blob(user.org()))
                .bind(local_blob(user))
                .fetch_one(&mut *self.inner)
                .await
                .map_err(StoreError::query("count a person's requests"))?
                .get_int("n")?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Forgets the stored netmaps that hold any of `texts`: those nodes get
    /// a whole netmap next instead of a difference.
    pub(crate) async fn forget_netmaps_with(
        &mut self,
        org: OrgId,
        backend: Backend,
        texts: &[String],
    ) -> Result<u64, StoreError> {
        let sql = match backend {
            Backend::Sqlite => {
                "DELETE FROM netmap_state WHERE org = $1 \
                 AND (instr(acked, $2) > 0 OR instr(sent, $2) > 0)"
            }
            Backend::Postgres => {
                "DELETE FROM netmap_state WHERE org = $1 \
                 AND (position($2 IN acked) > 0 OR position($2 IN sent) > 0)"
            }
        };
        let mut forgotten = 0;
        for text in texts {
            forgotten += sqlx::query(sql)
                .bind(org_blob(org))
                .bind(text.as_bytes().to_vec())
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("forget stored netmaps"))?
                .rows_affected();
        }
        Ok(forgotten)
    }

    /// The ids of every registered device, revoked ones included.
    pub(crate) async fn device_ids(
        &mut self,
        org: OrgId,
    ) -> Result<std::collections::BTreeSet<DeviceId>, StoreError> {
        sqlx::query("SELECT id FROM devices WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list device ids"))?
            .iter()
            .map(|row| row.get_id(org, "id"))
            .collect()
    }
}

impl Store {
    /// Rewrites a SQLite file without the pages deleted rows were in.
    /// Postgres reuses them on its own (autovacuum): nothing is done.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`], also when another process keeps the file
    /// busy.
    pub async fn compact(&self) -> Result<(), StoreError> {
        compact(&self.pool, self.backend).await
    }
}

/// [`Store::compact`] on any pool.
pub(crate) async fn compact(pool: &sqlx::AnyPool, backend: Backend) -> Result<(), StoreError> {
    if backend == Backend::Sqlite {
        for sql in ["VACUUM", "PRAGMA wal_checkpoint(TRUNCATE)"] {
            sqlx::raw_sql(sql)
                .execute(pool)
                .await
                .map_err(StoreError::query("compact the database file"))?;
        }
    }
    Ok(())
}
