//! How much the relay carries: per device, per address and in total.

use zudp::RelayLimits;

/// Bytes per second of one Mbit/s.
const BYTES_PER_MBIT: f64 = 125_000.0;
/// Frame size the frame budgets assume. A bulk transfer sends 1 300-byte
/// frames one way and small acknowledgements the other, each charged to
/// its sender; budgets by the size of full frames would run out of frames
/// long before bytes for anything smaller.
const BYTES_PER_FRAME: f64 = 400.0;
/// Seconds of a budget that may be spent at once.
const BURST_SECS: f64 = 0.25;
/// The least burst: some full-size frames, so that a small budget is slow
/// instead of dropping every burst.
const MIN_BURST_BYTES: f64 = 64_000.0;

/// What the relay forwards at most, in Mbit/s of relayed packets. A frame
/// is charged once, to the device that sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayBudget {
    /// Per device.
    pub device_mbps: u32,
    /// Per IPv4 address or IPv6 `/64`: every device behind one NAT
    /// together. An IPv6 `/48` may use twice as much.
    pub address_mbps: u32,
    /// For this replica.
    pub total_mbps: u32,
}

impl Default for RelayBudget {
    fn default() -> Self {
        Self {
            device_mbps: 50,
            address_mbps: 200,
            total_mbps: 500,
        }
    }
}

/// Frames per second, frames at once, bytes per second, bytes at once.
fn rates(mbps: f64) -> [(f64, f64); 2] {
    let bytes = mbps * BYTES_PER_MBIT;
    let burst = (bytes * BURST_SECS).max(MIN_BURST_BYTES);
    [
        (bytes / BYTES_PER_FRAME, burst / BYTES_PER_FRAME),
        (bytes, burst),
    ]
}

impl RelayBudget {
    /// Every scope of the budget and its bytes per second, for metrics.
    #[must_use]
    pub fn bytes_per_sec(self) -> [(&'static str, i64); 3] {
        let bytes = |mbps: u32| i64::from(mbps) * 125_000;
        [
            ("device", bytes(self.device_mbps)),
            ("address", bytes(self.address_mbps)),
            ("total", bytes(self.total_mbps)),
        ]
    }

    pub(super) fn limits(self) -> RelayLimits {
        let [device_frames, device_bytes] = rates(self.device_mbps.into());
        let [address_frames, address_bytes] = rates(self.address_mbps.into());
        let [site_frames, site_bytes] = rates(2.0 * f64::from(self.address_mbps));
        let [total_frames, total_bytes] = rates(self.total_mbps.into());
        RelayLimits::default()
            .packet_rate(device_frames.0, device_frames.1)
            .byte_rate(device_bytes.0, device_bytes.1)
            .ip_packet_rate(address_frames.0, address_frames.1)
            .ip_byte_rate(address_bytes.0, address_bytes.1)
            .prefix_packet_rate(site_frames.0, site_frames.1)
            .prefix_byte_rate(site_bytes.0, site_bytes.1)
            .total_packet_rate(total_frames.0, total_frames.1)
            .total_byte_rate(total_bytes.0, total_bytes.1)
    }
}
