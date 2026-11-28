use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use dropsite_identity::DeviceId;
use tokio::sync::oneshot;

use crate::CoreError;

pub const MAX_GLOBAL_CONCURRENT_PAIRINGS: usize = 3;
pub const MAX_PEER_FAILURES_PER_WINDOW: usize = 5;
pub const MAX_GLOBAL_ATTEMPTS_PER_MINUTE: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingSlotKind {
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundSlotAction {
    Proceed,
    YieldedOutboundAndProceed,
    RejectDuplicateKeepOutbound,
}

struct ActivePairingSlot {
    kind: PairingSlotKind,
    session_id: String,
    outbound_cancel: Option<oneshot::Sender<()>>,
}

/// Global + per-peer pairing rate limiter (`INV-PERF-03`, defeats `DeviceId` rotation brute force)
/// with deterministic simultaneous-initiation collision resolution (`PROTOCOL.md` §4.2).
pub struct PairingRateLimiter {
    active_peers: BTreeMap<DeviceId, ActivePairingSlot>,
    peer_failures: BTreeMap<DeviceId, VecDeque<Instant>>,
    global_attempts: VecDeque<Instant>,
    max_global_concurrent: usize,
    max_global_per_minute: usize,
    max_peer_failures: usize,
}

impl Default for PairingRateLimiter {
    fn default() -> Self {
        Self::new(
            MAX_GLOBAL_CONCURRENT_PAIRINGS,
            MAX_GLOBAL_ATTEMPTS_PER_MINUTE,
            MAX_PEER_FAILURES_PER_WINDOW,
        )
    }
}

impl PairingRateLimiter {
    pub fn new(
        max_global_concurrent: usize,
        max_global_per_minute: usize,
        max_peer_failures: usize,
    ) -> Self {
        Self {
            active_peers: BTreeMap::new(),
            peer_failures: BTreeMap::new(),
            global_attempts: VecDeque::new(),
            max_global_concurrent,
            max_global_per_minute,
            max_peer_failures,
        }
    }

    pub fn try_begin(&mut self, peer: DeviceId, session_id: String) -> Result<(), CoreError> {
        self.try_begin_outbound(peer, session_id, None)
    }

    pub fn try_begin_outbound(
        &mut self,
        peer: DeviceId,
        session_id: String,
        outbound_cancel: Option<oneshot::Sender<()>>,
    ) -> Result<(), CoreError> {
        let now = Instant::now();
        self.prune(now);
        self.check_global_and_failure_caps(&peer)?;
        if self.active_peers.contains_key(&peer) {
            return Err(CoreError::RateLimited(
                "pairing already active for peer".into(),
            ));
        }
        self.global_attempts.push_back(now);
        self.active_peers.insert(
            peer,
            ActivePairingSlot {
                kind: PairingSlotKind::Outbound,
                session_id,
                outbound_cancel,
            },
        );
        Ok(())
    }

    pub fn try_begin_inbound(
        &mut self,
        local_id: &DeviceId,
        peer: DeviceId,
        session_id: String,
    ) -> Result<InboundSlotAction, CoreError> {
        let now = Instant::now();
        self.prune(now);

        if let Some(existing) = self.active_peers.get(&peer) {
            if existing.kind == PairingSlotKind::Outbound {
                if should_yield_simultaneous_pairing(local_id, &peer) {
                    if let Some(mut old) = self.active_peers.remove(&peer)
                        && let Some(tx) = old.outbound_cancel.take()
                    {
                        let _ = tx.send(());
                    }
                    self.active_peers.insert(
                        peer,
                        ActivePairingSlot {
                            kind: PairingSlotKind::Inbound,
                            session_id,
                            outbound_cancel: None,
                        },
                    );
                    return Ok(InboundSlotAction::YieldedOutboundAndProceed);
                }
                return Ok(InboundSlotAction::RejectDuplicateKeepOutbound);
            }
            return Err(CoreError::RateLimited(
                "pairing already active for peer".into(),
            ));
        }

        self.check_global_and_failure_caps(&peer)?;
        self.global_attempts.push_back(now);
        self.active_peers.insert(
            peer,
            ActivePairingSlot {
                kind: PairingSlotKind::Inbound,
                session_id,
                outbound_cancel: None,
            },
        );
        Ok(InboundSlotAction::Proceed)
    }

    pub fn finish(&mut self, peer: &DeviceId, failed: bool) {
        self.active_peers.remove(peer);
        if failed {
            self.peer_failures
                .entry(*peer)
                .or_default()
                .push_back(Instant::now());
        }
    }

    /// Release slot ONLY if the currently held slot belongs to `session_id` (prevents a
    /// cancelled outbound task from accidentally freeing its replacement inbound slot).
    pub fn finish_session(&mut self, peer: &DeviceId, session_id: &str, count_failure: bool) {
        if self
            .active_peers
            .get(peer)
            .is_some_and(|s| s.session_id == session_id)
        {
            self.active_peers.remove(peer);
        }
        if count_failure {
            self.peer_failures
                .entry(*peer)
                .or_default()
                .push_back(Instant::now());
        }
    }

    pub fn active_count(&self) -> usize {
        self.active_peers.len()
    }

    fn check_global_and_failure_caps(&self, peer: &DeviceId) -> Result<(), CoreError> {
        if self.active_peers.len() >= self.max_global_concurrent {
            return Err(CoreError::RateLimited(
                "global concurrent pairing cap reached".into(),
            ));
        }
        if self.global_attempts.len() >= self.max_global_per_minute {
            return Err(CoreError::RateLimited(
                "global pairing rate limit exceeded".into(),
            ));
        }
        if let Some(fails) = self.peer_failures.get(peer)
            && fails.len() >= self.max_peer_failures
        {
            return Err(CoreError::RateLimited(
                "peer pairing failure limit exceeded".into(),
            ));
        }
        Ok(())
    }

    fn prune(&mut self, now: Instant) {
        let one_min = Duration::from_secs(60);
        let ten_min = Duration::from_secs(600);
        while self
            .global_attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) > one_min)
        {
            self.global_attempts.pop_front();
        }
        for q in self.peer_failures.values_mut() {
            while q.front().is_some_and(|t| now.duration_since(*t) > ten_min) {
                q.pop_front();
            }
        }
        self.peer_failures.retain(|_, q| !q.is_empty());
    }
}

/// Deterministic simultaneous-initiation tie-breaker (`PROTOCOL.md` §4.2).
/// Returns `true` if `local_id` should yield its outbound attempt and accept inbound `PairCommit`.
pub fn should_yield_simultaneous_pairing(local_id: &DeviceId, remote_id: &DeviceId) -> bool {
    local_id > remote_id
}
