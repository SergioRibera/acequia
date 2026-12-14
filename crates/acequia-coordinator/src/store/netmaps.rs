//! Per-device netmap state: the last netmap sent and the last one the
//! device acknowledged, so any replica can compute the next delta.

use acequia_core::{DeviceId, Netmap, NetmapVersion};

use super::{RowExt as _, StoreError, Tx, local_blob, org_blob};

/// What a device was last sent and last acknowledged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetmapState {
    /// Last netmap the device confirmed it applied.
    pub(crate) acked: Option<Netmap>,
    /// Last netmap sent, which may not have arrived.
    pub(crate) sent: Option<Netmap>,
}

impl Tx {
    pub(crate) async fn netmap_state(
        &mut self,
        device: DeviceId,
    ) -> Result<NetmapState, StoreError> {
        let row = sqlx::query(
            "SELECT acked_version, acked, sent_version, sent FROM netmap_state \
             WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read netmap state"))?;
        let Some(row) = row else {
            return Ok(NetmapState::default());
        };
        Ok(NetmapState {
            acked: decode(
                row.get_opt_int("acked_version")?,
                row.get_opt_blob("acked")?,
            )?,
            sent: decode(row.get_opt_int("sent_version")?, row.get_opt_blob("sent")?)?,
        })
    }

    pub(crate) async fn store_netmap_state(
        &mut self,
        device: DeviceId,
        state: &NetmapState,
    ) -> Result<(), StoreError> {
        let (acked_version, acked) = encode(state.acked.as_ref())?;
        let (sent_version, sent) = encode(state.sent.as_ref())?;
        sqlx::query(
            "INSERT INTO netmap_state (org, device_id, acked_version, acked, sent_version, sent) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org, device_id) DO UPDATE SET \
             acked_version = excluded.acked_version, acked = excluded.acked, \
             sent_version = excluded.sent_version, sent = excluded.sent",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(acked_version)
        .bind(acked)
        .bind(sent_version)
        .bind(sent)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("save netmap state"))?;
        Ok(())
    }
}

/// Encodes a netmap without underlay endpoints, which are never persisted.
fn encode(netmap: Option<&Netmap>) -> Result<(Option<i64>, Option<Vec<u8>>), StoreError> {
    let Some(netmap) = netmap else {
        return Ok((None, None));
    };
    let mut netmap = netmap.clone();
    for peer in netmap.peers.values_mut() {
        peer.endpoints.clear();
    }
    let version = i64::try_from(netmap.version.0)
        .map_err(|_| StoreError::corrupt("netmap version", netmap.version.0))?;
    let body =
        postcard::to_stdvec(&netmap).map_err(|error| StoreError::corrupt("netmap", error))?;
    Ok((Some(version), Some(body)))
}

fn decode(version: Option<i64>, body: Option<Vec<u8>>) -> Result<Option<Netmap>, StoreError> {
    let (Some(version), Some(body)) = (version, body) else {
        return Ok(None);
    };
    let netmap: Netmap =
        postcard::from_bytes(&body).map_err(|error| StoreError::corrupt("netmap", error))?;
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
