//! Receiver resume retention admission (owner decision D4).
//!
//! A receiver commits to a new resumable transfer only while its retention
//! limits admit one more. Dormant claims and live resumable receives both
//! count, so live transfers cannot all be committed and then discarded on
//! interruption. When the limit is reached the receiver declines before
//! persisting anything, and both peers continue without resume.

use std::sync::Arc;

use dropsite_identity::DeviceId;
use dropsite_transfers::{MAX_RESUME_RECORDS_PER_PEER, MAX_RESUME_RECORDS_PER_PROFILE};

use crate::engine::RuntimeShared;

/// A live resumable receive counted against the retention limits until the
/// transfer task ends. An interrupted transfer is moved into the dormant
/// registry before this drops, so it is briefly counted twice, never zero.
pub(crate) struct ReceiveSlot {
    shared: Arc<RuntimeShared>,
    token: u64,
}

impl Drop for ReceiveSlot {
    fn drop(&mut self) {
        if let Ok(mut live) = self.shared.resume_receive_slots.lock() {
            live.retain(|(token, _)| *token != self.token);
        }
    }
}

fn next_token() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Keep a retained claim counted while a retry activates it. Call while the
/// dormant registry lock that removed the claim is still held, so the slot
/// moves from dormant to live without ever being free. No capacity check:
/// the claim already owned this slot.
pub(crate) fn hold_activating(shared: &Arc<RuntimeShared>, peer: DeviceId) -> Option<ReceiveSlot> {
    let token = next_token();
    shared.resume_receive_slots.lock().ok()?.push((token, peer));
    Some(ReceiveSlot {
        shared: shared.clone(),
        token,
    })
}

pub(crate) fn admits(total: usize, for_peer: usize) -> bool {
    total < MAX_RESUME_RECORDS_PER_PROFILE && for_peer < MAX_RESUME_RECORDS_PER_PEER
}

/// Reserve retention for a new resumable receive from `peer`, or `None` when
/// the receiver must decline.
pub(crate) async fn try_reserve(
    shared: &Arc<RuntimeShared>,
    peer: DeviceId,
) -> Option<ReceiveSlot> {
    #[cfg(test)]
    if shared.config.receiver_resume_capacity_exhausted {
        return None;
    }
    let retained = shared.retained_resumes.lock().await;
    let mut live = shared.resume_receive_slots.lock().ok()?;
    let total = retained.len() + live.len();
    let for_peer = retained
        .values()
        .filter(|claim| claim.record.commitment.sender == peer)
        .count()
        + live.iter().filter(|(_, owner)| *owner == peer).count();
    if !admits(total, for_peer) {
        return None;
    }
    let token = next_token();
    live.push((token, peer));
    Some(ReceiveSlot {
        shared: shared.clone(),
        token,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn limits_count_profile_and_peer() {
        use super::admits;
        assert!(admits(0, 0));
        assert!(admits(7, 1));
        assert!(!admits(8, 0), "profile limit");
        assert!(!admits(3, 2), "peer limit");
    }
}
