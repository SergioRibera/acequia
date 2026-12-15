//! Per-device netmap state: the last netmap sent and the last one the
//! device acknowledged, so any replica can compute the next delta. Each is
//! stored with its version and content digest
//! ([`Netmap::content_digest`]), so a sync can tell an unchanged netmap
//! without decoding the stored one.
//!
//! Ids of the organization are stored relative to it, like on the wire.

use acequia_core::{DeviceId, Netmap, NetmapVersion};

use super::{RowExt as _, StoreError, Tx, local_blob, org_blob};

/// Version and content digest of a stored netmap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) version: NetmapVersion,
    pub(crate) digest: [u8; 32],
}

/// Which stored netmap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    /// The last one the device confirmed it applied.
    Acked,
    /// The last one sent, which may not have arrived.
    Sent,
}

/// What a device was last sent and last acknowledged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetmapHeads {
    pub(crate) acked: Option<Head>,
    pub(crate) sent: Option<Head>,
}

impl NetmapHeads {
    /// The stored netmap at `version`, preferring the acknowledged one.
    pub(crate) fn find(&self, version: NetmapVersion) -> Option<(Slot, Head)> {
        [(Slot::Acked, self.acked), (Slot::Sent, self.sent)]
            .into_iter()
            .find_map(|(slot, head)| {
                head.filter(|head| head.version == version)
                    .map(|h| (slot, h))
            })
    }
}

impl Tx {
    pub(crate) async fn netmap_heads(
        &mut self,
        device: DeviceId,
    ) -> Result<NetmapHeads, StoreError> {
        let row = sqlx::query(
            "SELECT acked_version, acked_digest, sent_version, sent_digest FROM netmap_state \
             WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read netmap state"))?;
        let Some(row) = row else {
            return Ok(NetmapHeads::default());
        };
        Ok(NetmapHeads {
            acked: head(
                row.get_opt_int("acked_version")?,
                row.get_opt_blob("acked_digest")?,
            )?,
            sent: head(
                row.get_opt_int("sent_version")?,
                row.get_opt_blob("sent_digest")?,
            )?,
        })
    }

    /// Decodes the stored netmap in `slot`.
    pub(crate) async fn netmap_body(
        &mut self,
        device: DeviceId,
        slot: Slot,
    ) -> Result<Option<Netmap>, StoreError> {
        let query = match slot {
            Slot::Acked => {
                "SELECT acked_version AS version, acked AS body FROM netmap_state \
                 WHERE org = $1 AND device_id = $2"
            }
            Slot::Sent => {
                "SELECT sent_version AS version, sent AS body FROM netmap_state \
                 WHERE org = $1 AND device_id = $2"
            }
        };
        let row = sqlx::query(query)
            .bind(org_blob(device.org()))
            .bind(local_blob(device))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read a stored netmap"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let (Some(version), Some(body)) = (row.get_opt_int("version")?, row.get_opt_blob("body")?)
        else {
            return Ok(None);
        };
        let netmap = Netmap::decode(&body, Some(device.org()))
            .map_err(|error| StoreError::corrupt("netmap", error))?;
        let column =
            u64::try_from(version).map_err(|_| StoreError::corrupt("netmap version", version))?;
        if netmap.version != NetmapVersion(column) {
            return Err(StoreError::corrupt(
                "netmap",
                "stored version does not match its body",
            ));
        }
        Ok(Some(netmap))
    }

    /// Records `netmap` as the last one sent. Underlay endpoints are never
    /// persisted.
    pub(crate) async fn store_sent(
        &mut self,
        device: DeviceId,
        netmap: &Netmap,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        let version = i64::try_from(netmap.version.0)
            .map_err(|_| StoreError::corrupt("netmap version", netmap.version.0))?;
        let body = if netmap.peers.values().any(|peer| !peer.endpoints.is_empty()) {
            let mut stripped = netmap.clone();
            for peer in stripped.peers.values_mut() {
                peer.endpoints.clear();
            }
            stripped.encode(Some(device.org()))
        } else {
            netmap.encode(Some(device.org()))
        }
        .map_err(|error| StoreError::corrupt("netmap", error))?;
        sqlx::query(
            "INSERT INTO netmap_state (org, device_id, sent_version, sent, sent_digest) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (org, device_id) DO UPDATE SET \
             sent_version = excluded.sent_version, sent = excluded.sent, \
             sent_digest = excluded.sent_digest",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(version)
        .bind(body)
        .bind(digest.to_vec())
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("save the sent netmap"))?;
        Ok(())
    }

    /// Records that the device holds the netmap last sent: copied in place,
    /// never decoded or encoded again.
    pub(crate) async fn ack_sent(&mut self, device: DeviceId) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE netmap_state SET acked_version = sent_version, acked = sent, \
             acked_digest = sent_digest WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("save the acknowledged netmap"))?;
        Ok(())
    }
}

fn head(version: Option<i64>, digest: Option<Vec<u8>>) -> Result<Option<Head>, StoreError> {
    let (Some(version), Some(digest)) = (version, digest) else {
        return Ok(None);
    };
    let version =
        u64::try_from(version).map_err(|_| StoreError::corrupt("netmap version", version))?;
    let digest = <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| StoreError::corrupt("netmap digest", format!("{} bytes", digest.len())))?;
    Ok(Some(Head {
        version: NetmapVersion(version),
        digest,
    }))
}
