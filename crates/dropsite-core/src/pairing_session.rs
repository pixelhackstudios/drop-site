use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_identity::{DeviceCertificate, DeviceId, TrustedDeviceRecord};
use dropsite_transfers::StreamAdmissionPermit;
use dropsite_transport::{IrohConnection, IrohRecvStream, IrohSendStream};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::oneshot;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::pairing::{InboundSlotAction, PairingOutcome, execute_pairing_responder};
use crate::state::{CoreEvent, PairingState, PendingPairingView};

pub(crate) async fn handle_inbound_pairing(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    h_id: &[u8; 32],
    remote_cert: &DeviceCertificate,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    admission: StreamAdmissionPermit,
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
    // Transfer admission ownership to the pairing rate-limiter slot only after acquiring it.
    drop(admission);
    match action {
        Ok(InboundSlotAction::RejectDuplicateKeepOutbound) => {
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
    let (sid_opt, outcome) = execute_pairing_responder(
        conn,
        send,
        recv,
        h_id,
        shared.config.pairing_timeout,
        move |sid, sas| async move {
            let (tx, rx) = oneshot::channel();
            register_pairing_prompt(
                &s_cb,
                hex::encode(sid),
                peer_id,
                label,
                sas.display_for_user(),
                tx,
            )
            .await;
            rx.await.unwrap_or(false)
        },
    )
    .await;

    let prompt_key = sid_opt.map(hex::encode).unwrap_or_else(|| slot_key.clone());
    match &outcome {
        Ok(PairingOutcome::TimedOut) => conn.close(5, b"pairing-timeout"),
        Err(_) => conn.close(2, b"pairing-error"),
        _ => {}
    }
    finalize_pairing(shared, &slot_key, &prompt_key, remote_cert, outcome).await
}

pub(crate) async fn register_pairing_prompt(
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

pub(crate) async fn finalize_pairing(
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
            let record = TrustedDeviceRecord {
                device_id: peer_id,
                user_id: peer_cert.user_id,
                device_label: peer_cert.device_label.clone(),
                trusted_at_unix: now,
            };
            let persist_res = shared
                .trust_blocking(move |trust| trust.trust_device(record))
                .await;
            if let Err(e) = persist_res {
                release_failed_pairing(shared, &peer_id, slot_key, prompt_key, e.to_string()).await;
                return Err(e.into());
            }
            shared
                .rate_limiter
                .lock()
                .await
                .finish_session(&peer_id, slot_key, false);
            let list = shared
                .trust_blocking(|trust| trust.list_trusted())
                .await
                .unwrap_or_default();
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
            shared
                .rate_limiter
                .lock()
                .await
                .finish_session(&peer_id, slot_key, false);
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
    shared
        .rate_limiter
        .lock()
        .await
        .finish_session(peer_id, slot_key, true);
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
