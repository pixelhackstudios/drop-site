use std::future::Future;
use std::time::Duration;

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

pub use crate::rate_limit::{
    InboundSlotAction, MAX_GLOBAL_ATTEMPTS_PER_MINUTE, MAX_GLOBAL_CONCURRENT_PAIRINGS,
    MAX_PEER_FAILURES_PER_WINDOW, PairingRateLimiter, PairingSlotKind,
    should_yield_simultaneous_pairing,
};

pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingOutcome {
    MutuallyAccepted,
    LocalRejected,
    RemoteRejected,
    CommitUncertain(String),
    TimedOut,
    YieldedToInbound,
}

/// Execute commit-then-reveal pairing as Initiator under a single overall deadline covering
/// the entire exchange, plus clean cancellation on simultaneous-initiation yield.
#[allow(clippy::too_many_arguments)]
pub async fn execute_pairing_initiator<F, Fut>(
    conn: &IrohConnection,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    h_id: &[u8; 32],
    pair_session_id: [u8; 16],
    deadline: Duration,
    cancel_rx: oneshot::Receiver<()>,
    on_sas_ready: F,
) -> Result<PairingOutcome, CoreError>
where
    F: FnOnce(SasCode) -> Fut,
    Fut: Future<Output = bool>,
{
    let exchange = async {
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
            return Err(
                ProtocolError::Violation("PairChallenge session ID mismatch".into()).into(),
            );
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
    };

    tokio::select! {
        biased;
        _ = cancel_rx => Ok(PairingOutcome::YieldedToInbound),
        res = tokio::time::timeout(deadline, exchange) => match res {
            Ok(inner) => inner,
            Err(_) => {
                let _ = write_cbor_frame(send, &PairDecision::Reject, MAX_HANDSHAKE_FRAME_BYTES).await;
                Ok(PairingOutcome::TimedOut)
            }
        }
    }
}

/// Execute commit-then-reveal pairing as Responder under a single overall deadline covering
/// every message from `PairCommit` through final verified `PairDecision`.
pub async fn execute_pairing_responder<F, Fut>(
    conn: &IrohConnection,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    h_id: &[u8; 32],
    deadline: Duration,
    on_sas_ready: F,
) -> (Option<[u8; 16]>, Result<PairingOutcome, CoreError>)
where
    F: FnOnce([u8; 16], SasCode) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut observed_sid: Option<[u8; 16]> = None;
    let outcome_res = {
        let sid_slot = &mut observed_sid;
        let exchange = async {
            let commit: PairCommit = read_cbor_frame(recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
            *sid_slot = Some(commit.pair_session_id);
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
                return Err(
                    ProtocolError::Violation("PairReveal session ID mismatch".into()).into(),
                );
            }
            verify_pair_commit(h_id, &commit.pair_session_id, &reveal.r_i, &commit.commit_i)?;

            let sid = commit.pair_session_id;
            complete_decision_exchange(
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
            .await
        };

        tokio::time::timeout(deadline, exchange).await
    };

    match outcome_res {
        Ok(inner) => (observed_sid, inner),
        Err(_) => {
            let _ = write_cbor_frame(send, &PairDecision::Reject, MAX_HANDSHAKE_FRAME_BYTES).await;
            (observed_sid, Ok(PairingOutcome::TimedOut))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn complete_decision_exchange<F, Fut>(
    conn: &IrohConnection,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    role: HandshakeRole,
    h_id: &[u8; 32],
    pair_session_id: &[u8; 16],
    r_i: &[u8; 32],
    r_r: &[u8; 32],
    on_sas_ready: F,
) -> Result<PairingOutcome, CoreError>
where
    F: FnOnce(SasCode) -> Fut,
    Fut: Future<Output = bool>,
{
    let h_pair = pair_transcript_hash(h_id, pair_session_id, r_i, r_r)?;
    let sas_exp = conn.export_keying_material(b"dropsite-v1-pairing-sas", &h_pair)?;
    let sas = derive_unbiased_sas_6digit(&sas_exp);
    let local_accepted = on_sas_ready(sas).await;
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
        return Ok(PairingOutcome::CommitUncertain(format!(
            "send accept failed: {e}"
        )));
    }
    let _ = send.finish();

    match read_cbor_frame::<PairDecision>(recv, MAX_HANDSHAKE_FRAME_BYTES).await {
        Ok(PairDecision::Accept { mac }) => {
            verify_pair_confirm_mac(&sas_exp, role.opposite(), &h_pair, &mac)?;
            // Best-effort wait for the peer's QUIC stack to acknowledge our FIN-terminated
            // PairDecision::Accept before returning (prevents an immediate caller shutdown such
            // as CLI `pair` exit from dropping the packet in flight, while never failing if the
            // peer already read our Accept and closed the connection before flushing a final ACK).
            let _ =
                tokio::time::timeout(Duration::from_millis(500), send.wait_acknowledged()).await;
            Ok(PairingOutcome::MutuallyAccepted)
        }
        Ok(PairDecision::Reject) => Ok(PairingOutcome::RemoteRejected),
        Err(e) => Ok(PairingOutcome::CommitUncertain(format!(
            "interrupted before remote accept: {e}"
        ))),
    }
}
