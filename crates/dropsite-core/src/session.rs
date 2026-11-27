use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dropsite_identity::{DeviceCertificate, DeviceId, TrustedDeviceRecord};
use dropsite_protocol::{
    HandshakeRole, ProtocolError, STREAM_KIND_CONTROL, STREAM_KIND_PAIRING,
};
use dropsite_transport::{ConnectionTicket, IrohConnection};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::oneshot;

use crate::CoreError;
use crate::control::handle_control_stream;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::pairing::{
    InboundSlotAction, PairingOutcome, execute_pairing_initiator, execute_pairing_responder,
};
use crate::state::{CoreEvent, PairingState, PendingPairingView};
use crate::wire::{read_stream_kind, run_identity_handshake, write_stream_kind};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) async fn initiate_pairing(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
) -> Result<(), CoreError> {
    let conn = shared.endpoint.connect_ticket(&ticket).await?;
    let verified = run_identity_handshake(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
    )
    .await?;

    let peer_id = verified.remote_cert.device_id;
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let sid_hex = hex::encode(sid);
    let (cancel_tx, cancel_rx) = oneshot::channel();
    shared
        .rate_limiter
        .lock()
        .await
        .try_begin_outbound(peer_id, sid_hex.clone(), Some(cancel_tx))?;

    // Every error after slot acquisition MUST flow through `finalize_pairing` to guarantee cleanup.
    let outcome = run_outbound_stream(&shared, &conn, &verified.h_id, &verified.remote_cert, sid, &sid_hex, cancel_rx).await;
    if matches!(outcome, Ok(PairingOutcome::TimedOut | PairingOutcome::YieldedToInbound)) {
        conn.close(5, b"pairing-ended");
    }
    finalize_pairing(&shared, &sid_hex, &sid_hex, &verified.remote_cert, outcome).await
}

async fn run_outbound_stream(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    h_id: &[u8; 32],
    peer_cert: &DeviceCertificate,
    sid: [u8; 16],
    sid_hex: &str,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<PairingOutcome, CoreError> {
    let (mut send, mut recv) = conn.open_bi().await?;
    write_stream_kind(&mut send, STREAM_KIND_PAIRING).await?;
    let s_cb = shared.clone();
    let peer_id = peer_cert.device_id;
    let label = peer_cert.device_label.clone();
    let sid_cb = sid_hex.to_owned();
    execute_pairing_initiator(
        conn,
        &mut send,
        &mut recv,
        h_id,
        sid,
        shared.pairing_timeout,
        cancel_rx,
        move |sas| async move {
            let (tx, rx) = oneshot::channel();
            register_pairing_prompt(&s_cb, sid_cb, peer_id, label, sas.display_for_user(), tx).await;
            rx.await.unwrap_or(false)
        },
    )
    .await
}

pub(crate) async fn handle_incoming_connection(
    shared: Arc<RuntimeShared>,
    conn: IrohConnection,
) -> Result<(), CoreError> {
    let verified = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        run_identity_handshake(
            &conn,
            shared.endpoint.local_principal(),
            &shared.identity,
            HandshakeRole::Responder,
        ),
    )
    .await
    .map_err(|_| {
        conn.close(5, b"handshake-timeout");
        CoreError::Protocol(ProtocolError::Violation("identity handshake timed out".into()))
    })??;

    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let kind = read_stream_kind(&mut recv).await?;
        match kind {
            STREAM_KIND_PAIRING => {
                handle_inbound_pairing(&shared, &conn, &verified.h_id, &verified.remote_cert, &mut send, &mut recv)
                    .await?;
            }
            STREAM_KIND_CONTROL => {
                handle_control_stream(&shared, verified.remote_cert.device_id, &mut send, &mut recv)
                    .await?;
            }
            _ => {
                conn.close(3, b"unknown-stream-kind");
                break;
            }
        }
    }
    Ok(())
}

async fn handle_inbound_pairing(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    h_id: &[u8; 32],
    remote_cert: &DeviceCertificate,
    send: &mut dropsite_transport::IrohSendStream,
    recv: &mut dropsite_transport::IrohRecvStream,
) -> Result<(), CoreError> {
    let peer_id = remote_cert.device_id;
    let mut slot_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut slot_nonce);
    let slot_key = format!("in-{}", hex::encode(slot_nonce));

    let action = shared.rate_limiter.lock().await.try_begin_inbound(
        &shared.identity.device_id(),
        peer_id,
        slot_key.clone(),
    );
    match action {
        Ok(InboundSlotAction::RejectDuplicateKeepOutbound) => {
            tracing::info!(
                peer = %peer_id.short_hex(),
                "simultaneous pairing tie-break: keeping outbound attempt"
            );
            conn.close(4, b"simultaneous-tie-break");
            return Ok(());
        }
        Ok(InboundSlotAction::Proceed | InboundSlotAction::YieldedOutboundAndProceed) => {}
        Err(e) => {
            tracing::warn!(peer = %peer_id.short_hex(), error = %e, "pairing rate-limited");
            conn.close(1, b"rate-limited");
            return Err(e);
        }
    }

    let s_cb = shared.clone();
    let label = remote_cert.device_label.clone();
    let (sid_opt, outcome) = execute_pairing_responder(conn, send, recv, h_id, shared.pairing_timeout, move |sid, sas| async move {
        let (tx, rx) = oneshot::channel();
        register_pairing_prompt(&s_cb, hex::encode(sid), peer_id, label, sas.display_for_user(), tx).await;
        rx.await.unwrap_or(false)
    })
    .await;

    let prompt_key = sid_opt.map(hex::encode).unwrap_or_else(|| slot_key.clone());
    match &outcome {
        Ok(PairingOutcome::TimedOut) => conn.close(5, b"pairing-timeout"),
        Err(_) => conn.close(2, b"pairing-error"),
        _ => {}
    }
    finalize_pairing(shared, &slot_key, &prompt_key, remote_cert, outcome).await
}

async fn register_pairing_prompt(
    shared: &Arc<RuntimeShared>,
    session_id_hex: String,
    peer_device_id: DeviceId,
    peer_label: String,
    sas_display: String,
    tx: oneshot::Sender<bool>,
) {
    shared
        .pending_decisions
        .lock()
        .await
        .insert(session_id_hex.clone(), tx);
    let view = PendingPairingView {
        session_id_hex: session_id_hex.clone(),
        peer_device_id,
        peer_label: peer_label.clone(),
        sas_display: sas_display.clone(),
        state: PairingState::AwaitingUserConfirm,
    };
    let seq = mutate_snapshot(shared, |st| {
        st.pending_pairings.insert(session_id_hex.clone(), view);
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::PairingPrompt {
        seq,
        session_id_hex,
        peer_device_id,
        peer_label,
        sas_display,
    });
}

async fn finalize_pairing(
    shared: &Arc<RuntimeShared>,
    slot_key: &str,
    prompt_key: &str,
    peer_cert: &DeviceCertificate,
    outcome: Result<PairingOutcome, CoreError>,
) -> Result<(), CoreError> {
    let peer_id = peer_cert.device_id;
    shared.pending_decisions.lock().await.remove(prompt_key);

    match outcome {
        Ok(PairingOutcome::MutuallyAccepted) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let persist_res = shared.trust.trust_device(TrustedDeviceRecord {
                device_id: peer_id,
                user_id: peer_cert.user_id,
                device_label: peer_cert.device_label.clone(),
                trusted_at_unix: now,
            });
            if let Err(e) = persist_res {
                release_failed_pairing(shared, &peer_id, slot_key, prompt_key, e.to_string()).await;
                return Err(e.into());
            }
            shared.rate_limiter.lock().await.finish_session(&peer_id, slot_key, false);
            let list = shared.trust.list_trusted().unwrap_or_default();
            let seq = mutate_snapshot(shared, |st| {
                st.pending_pairings.remove(prompt_key);
                st.trusted_devices = list;
            })
            .await;
            let _ = shared.event_tx.send(CoreEvent::PairingCompleted {
                seq,
                session_id_hex: prompt_key.into(),
                peer_device_id: peer_id,
            });
            let _ = shared.event_tx.send(CoreEvent::TrustChanged { seq });
            Ok(())
        }
        Ok(PairingOutcome::YieldedToInbound) => {
            shared.rate_limiter.lock().await.finish_session(&peer_id, slot_key, false);
            mutate_snapshot(shared, |st| {
                st.pending_pairings.remove(prompt_key);
            })
            .await;
            Ok(())
        }
        Ok(other) => {
            release_failed_pairing(shared, &peer_id, slot_key, prompt_key, format!("{other:?}"))
                .await;
            Ok(())
        }
        Err(e) => {
            release_failed_pairing(shared, &peer_id, slot_key, prompt_key, e.to_string()).await;
            Err(e)
        }
    }
}

async fn release_failed_pairing(
    shared: &Arc<RuntimeShared>,
    peer_id: &DeviceId,
    slot_key: &str,
    prompt_key: &str,
    reason: String,
) {
    shared.rate_limiter.lock().await.finish_session(peer_id, slot_key, true);
    let seq = mutate_snapshot(shared, |st| {
        st.pending_pairings.remove(prompt_key);
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::PairingFailed {
        seq,
        session_id_hex: prompt_key.into(),
        reason,
    });
}
