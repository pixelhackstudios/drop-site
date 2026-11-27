use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    HandshakeRole, MAX_HANDSHAKE_FRAME_BYTES, PairChallenge, PairCommit, PairDecision, PairReveal,
    ProtocolError, SasCode, derive_unbiased_sas_6digit, pair_commit_hash, pair_confirm_mac,
    pair_transcript_hash, verify_pair_commit, verify_pair_confirm_mac,
};
use dropsite_transport::{IrohConnection, IrohRecvStream, IrohSendStream};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::oneshot;

use crate::CoreError;
use crate::wire::{read_cbor_frame, write_cbor_frame};

pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_GLOBAL_CONCURRENT_PAIRINGS: usize = 3;
pub const MAX_PEER_FAILURES_PER_WINDOW: usize = 5;
pub const MAX_GLOBAL_ATTEMPTS_PER_MINUTE: usize = 12;

/// Global + per-peer pairing rate limiter (`INV-PERF-03`, defeats `DeviceId` rotation brute force).
pub struct PairingRateLimiter {
    active_peers: BTreeMap<DeviceId, String>,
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
        let now = Instant::now();
        self.prune(now);

        if self.active_peers.contains_key(&peer) {
            return Err(CoreError::RateLimited("pairing already active for peer".into()));
        }
        if self.active_peers.len() >= self.max_global_concurrent {
            return Err(CoreError::RateLimited("global concurrent pairing cap reached".into()));
        }
        if self.global_attempts.len() >= self.max_global_per_minute {
            return Err(CoreError::RateLimited("global pairing rate limit exceeded".into()));
        }
        if let Some(fails) = self.peer_failures.get(&peer)
            && fails.len() >= self.max_peer_failures
        {
            return Err(CoreError::RateLimited("peer pairing failure limit exceeded".into()));
        }
        self.global_attempts.push_back(now);
        self.active_peers.insert(peer, session_id);
        Ok(())
    }

    pub fn finish(&mut self, peer: &DeviceId, failed: bool) {
        self.active_peers.remove(peer);
        if failed {
            let now = Instant::now();
            self.peer_failures.entry(*peer).or_default().push_back(now);
        }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingOutcome {
    MutuallyAccepted,
    LocalRejected,
    RemoteRejected,
    CommitUncertain(String),
    TimedOut,
}

/// Execute commit-then-reveal pairing as Initiator (`PROTOCOL.md` §4).
/// Grants `PairingOutcome::MutuallyAccepted` ONLY when BOTH local user accepted AND
/// verified remote `PairDecision::Accept { mac }` is received.
pub async fn execute_pairing_initiator(
    conn: &IrohConnection,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    h_id: &[u8; 32],
    pair_session_id: [u8; 16],
    on_sas_ready: impl FnOnce(SasCode) -> oneshot::Receiver<bool>,
) -> Result<PairingOutcome, CoreError> {
    let mut r_i = [0u8; 32];
    OsRng.fill_bytes(&mut r_i);
    let commit_i = pair_commit_hash(h_id, &pair_session_id, &r_i)?;
    write_cbor_frame(
        send,
        &PairCommit {
            pair_session_id,
            commit_i,
        },
        MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await?;

    let challenge: PairChallenge = read_cbor_frame(recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
    if challenge.pair_session_id != pair_session_id {
        return Err(ProtocolError::Violation("PairChallenge session ID mismatch".into()).into());
    }

    write_cbor_frame(
        send,
        &PairReveal {
            pair_session_id,
            r_i,
        },
        MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await?;

    complete_decision_exchange(
        conn,
        send,
        recv,
        HandshakeRole::Initiator,
        h_id,
        &pair_session_id,
        &r_i,
        &challenge.r_r,
        on_sas_ready,
    )
    .await
}

/// Execute commit-then-reveal pairing as Responder (`PROTOCOL.md` §4).
pub async fn execute_pairing_responder(
    conn: &IrohConnection,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    h_id: &[u8; 32],
    on_sas_ready: impl FnOnce([u8; 16], SasCode) -> oneshot::Receiver<bool>,
) -> Result<([u8; 16], PairingOutcome), CoreError> {
    let commit: PairCommit = read_cbor_frame(recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
    let mut r_r = [0u8; 32];
    OsRng.fill_bytes(&mut r_r);
    write_cbor_frame(
        send,
        &PairChallenge {
            pair_session_id: commit.pair_session_id,
            r_r,
        },
        MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await?;

    let reveal: PairReveal = read_cbor_frame(recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
    if reveal.pair_session_id != commit.pair_session_id {
        return Err(ProtocolError::Violation("PairReveal session ID mismatch".into()).into());
    }
    verify_pair_commit(h_id, &commit.pair_session_id, &reveal.r_i, &commit.commit_i)?;

    let sid = commit.pair_session_id;
    let outcome = complete_decision_exchange(
        conn,
        send,
        recv,
        HandshakeRole::Responder,
        h_id,
        &sid,
        &reveal.r_i,
        &r_r,
        move |sas| on_sas_ready(sid, sas),
    )
    .await?;
    Ok((sid, outcome))
}

#[allow(clippy::too_many_arguments)]
async fn complete_decision_exchange(
    conn: &IrohConnection,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    role: HandshakeRole,
    h_id: &[u8; 32],
    pair_session_id: &[u8; 16],
    r_i: &[u8; 32],
    r_r: &[u8; 32],
    on_sas_ready: impl FnOnce(SasCode) -> oneshot::Receiver<bool>,
) -> Result<PairingOutcome, CoreError> {
    let h_pair = pair_transcript_hash(h_id, pair_session_id, r_i, r_r)?;
    let sas_exp = conn.export_keying_material(b"dropsite-v1-pairing-sas", &h_pair)?;
    let sas = derive_unbiased_sas_6digit(&sas_exp);
    let decision_rx = on_sas_ready(sas);

    let local_accepted = match tokio::time::timeout(PAIRING_TIMEOUT, decision_rx).await {
        Ok(Ok(true)) => true,
        Ok(Ok(false)) | Ok(Err(_)) => false,
        Err(_) => {
            let _ = write_cbor_frame(send, &PairDecision::Reject, MAX_HANDSHAKE_FRAME_BYTES).await;
            return Ok(PairingOutcome::TimedOut);
        }
    };

    if !local_accepted {
        let _ = write_cbor_frame(send, &PairDecision::Reject, MAX_HANDSHAKE_FRAME_BYTES).await;
        let _ = send.finish();
        return Ok(PairingOutcome::LocalRejected);
    }

    let my_mac = pair_confirm_mac(&sas_exp, role, &h_pair);
    if let Err(e) = write_cbor_frame(
        send,
        &PairDecision::Accept { mac: my_mac },
        MAX_HANDSHAKE_FRAME_BYTES,
    )
    .await
    {
        return Ok(PairingOutcome::CommitUncertain(format!("send accept failed: {e}")));
    }
    let _ = send.finish();

    // Require verified remote PairDecision::Accept BEFORE granting durable trust!
    match tokio::time::timeout(
        PAIRING_TIMEOUT,
        read_cbor_frame::<PairDecision>(recv, MAX_HANDSHAKE_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(PairDecision::Accept { mac })) => {
            verify_pair_confirm_mac(&sas_exp, role.opposite(), &h_pair, &mac)?;
            Ok(PairingOutcome::MutuallyAccepted)
        }
        Ok(Ok(PairDecision::Reject)) => Ok(PairingOutcome::RemoteRejected),
        Ok(Err(e)) => Ok(PairingOutcome::CommitUncertain(format!(
            "interrupted before remote accept: {e}"
        ))),
        Err(_) => Ok(PairingOutcome::TimedOut),
    }
}
