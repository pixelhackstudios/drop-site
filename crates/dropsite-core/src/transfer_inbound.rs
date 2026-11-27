use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, ReceiverTransferFsm, TransferCancel, TransferCancelReason,
    TransferErrorFrame, TransferMessage, TransferRejectReason,
};
use dropsite_transfers::{StreamAdmissionPermit, ValidatedSingleFileOffer, check_space_budget};
use dropsite_transport::{IrohRecvStream, IrohSendStream};
use tokio::sync::oneshot;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_inbound_active::{
    finalize_transfer_record, run_post_consent_receiver, send_reject,
};
use crate::transfer_state::{TransferDirection, TransferState, TransferView, WireTransferKey};
use crate::wire::{
    VerifiedPeerSession, read_cbor_frame, read_cbor_frame_with_timeout,
    write_cbor_frame_with_timeout,
};

/// Handle an inbound `STREAM_KIND_TRANSFER_CONTROL` (`0x04`) stream.
/// Enforces pre-decode trust check (`INV-SEC-03`), session-scoped identity, explicit receiver
/// consent before any disk writes, trust revocation, and guaranteed RAII permit release.
pub(crate) async fn handle_inbound_transfer_control(
    shared: Arc<RuntimeShared>,
    verified: VerifiedPeerSession,
    mut send: IrohSendStream,
    mut recv: IrohRecvStream,
    admission_permit: StreamAdmissionPermit,
) -> Result<(), CoreError> {
    let peer_id = verified.remote_cert.device_id;
    let setup_timeout = shared.config.stream_setup_timeout;

    // 1. Pre-decode trust gate (INV-SEC-03): reject untrusted peers BEFORE decoding Offer CBOR!
    if !shared.trust.is_trusted(&peer_id)? {
        send_error(&mut send, None, ErrorCode::NotTrusted, "peer device is not trusted", setup_timeout).await;
        return Ok(());
    }

    // 2. Decode bounded TransferOffer within offer deadline.
    let msg: TransferMessage = match read_cbor_frame_with_timeout(
        &mut recv,
        MAX_CONTROL_FRAME_BYTES,
        shared.config.transfer_offer_timeout,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => {
            send_error(&mut send, None, ErrorCode::ProtocolViolation, "invalid or timed-out transfer offer frame", setup_timeout).await;
            return Err(e);
        }
    };

    let offer = match msg {
        TransferMessage::Offer(o) => o,
        _ => {
            send_error(&mut send, msg.transfer_id(), ErrorCode::InvalidStateTransition, "expected TransferOffer as first frame", setup_timeout).await;
            return Ok(());
        }
    };

    // 3. Validate INV-FS-01 filename and protocol bounds before consent UI.
    let Ok(validated) = ValidatedSingleFileOffer::validate(&verified.h_id, &offer) else {
        send_reject(&mut send, offer.transfer_id, TransferRejectReason::InvalidOffer, setup_timeout).await;
        return Ok(());
    };

    // 4. Verify receive_dir configured and free-space floor satisfied.
    let Some(receive_dir) = shared.config.receive_dir.as_deref() else {
        send_reject(&mut send, offer.transfer_id, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return Ok(());
    };
    let Ok(avail) = shared.free_space.available_bytes(receive_dir) else {
        send_reject(&mut send, offer.transfer_id, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return Ok(());
    };
    let reserved = shared.budgets.snapshot().reserved_staging_bytes;
    let floor = shared.budgets.config().min_free_space_bytes;
    if check_space_budget(avail, validated.total_bytes, reserved, floor).is_err() {
        send_reject(&mut send, offer.transfer_id, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return Ok(());
    }

    // 5. Acquire PendingOfferPermit and register session-scoped WireTransferKey (rejects duplicates).
    let Ok(pending_permit) = shared.budgets.try_acquire_pending_offer(peer_id) else {
        send_reject(&mut send, offer.transfer_id, TransferRejectReason::ResourceLimit, setup_timeout).await;
        return Ok(());
    };

    let mut fsm = ReceiverTransferFsm::new(verified.h_id);
    if fsm.on_offer(offer).is_err() {
        send_reject(&mut send, validated.transfer_id, TransferRejectReason::InvalidOffer, setup_timeout).await;
        return Ok(());
    }

    let local_id = shared.next_transfer_local_id.fetch_add(1, Ordering::Relaxed);
    let wire_key = WireTransferKey {
        peer_device_id: peer_id,
        session_h_id: verified.h_id,
        transfer_id: validated.transfer_id,
    };
    let (consent_tx, consent_rx) = oneshot::channel();
    let Ok(mut cancel_rx) = shared
        .transfer_registry
        .lock()
        .await
        .register(wire_key, local_id, Some(consent_tx))
    else {
        send_reject(&mut send, validated.transfer_id, TransferRejectReason::DuplicateTransferId, setup_timeout).await;
        return Ok(());
    };

    // Hand off pre-offer admission permit now that PendingOfferPermit + registry own this offer.
    drop(admission_permit);

    let tid_hex = validated.transfer_id.to_hex();
    let mut view = TransferView {
        local_id,
        transfer_id_hex: tid_hex.clone(),
        direction: TransferDirection::Inbound,
        peer_device_id: peer_id,
        peer_label: verified.remote_cert.device_label.clone(),
        file_name: validated.file_name.as_str().to_owned(),
        total_bytes: validated.total_bytes,
        bytes_prepared: 0,
        bytes_transferred: 0,
        state: TransferState::PendingConsent,
        bao_root_hex: None,
    };
    let seq = mutate_snapshot(&shared, |st| {
        st.pending_transfer_offers.insert(local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferOfferReceived {
        seq,
        local_id,
        transfer_id_hex: tid_hex,
        peer_device_id: peer_id,
        peer_label: view.peer_label.clone(),
        file_name: view.file_name.clone(),
        total_bytes: view.total_bytes,
    });

    // 6. Await explicit user consent, peer cancel, local cancel/revoke, or consent timeout.
    let consent_deadline = tokio::time::sleep(shared.config.transfer_consent_timeout);
    tokio::pin!(consent_deadline);
    let mut consent_rx = consent_rx;

    let final_state = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            let _ = write_cbor_frame_with_timeout(
                &mut send,
                &TransferMessage::Cancel(TransferCancel { transfer_id: validated.transfer_id, reason }),
                MAX_CONTROL_FRAME_BYTES,
                setup_timeout,
            ).await;
            let _ = send.finish();
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        decision = &mut consent_rx => {
            match decision {
                Ok(true) => {
                    run_post_consent_receiver(
                        &shared,
                        &mut fsm,
                        &mut view,
                        pending_permit,
                        &mut send,
                        &mut recv,
                        &mut cancel_rx,
                    )
                    .await
                }
                Ok(false) => {
                    if let Ok(r) = fsm.on_local_reject(TransferRejectReason::UserDeclined) {
                        let _ = write_cbor_frame_with_timeout(
                            &mut send,
                            &TransferMessage::Reject(r),
                            MAX_CONTROL_FRAME_BYTES,
                            setup_timeout,
                        ).await;
                        let _ = send.finish();
                    }
                    TransferState::Rejected { reason: "UserDeclined".into() }
                }
                Err(_) => TransferState::Cancelled { reason: "consent channel closed".into() },
            }
        }
        remote = read_cbor_frame::<TransferMessage>(&mut recv, MAX_CONTROL_FRAME_BYTES) => {
            match remote {
                Ok(TransferMessage::Cancel(c)) => {
                    let _ = fsm.on_remote_cancel(&c);
                    TransferState::Cancelled { reason: format!("{:?}", c.reason) }
                }
                Ok(TransferMessage::Error(e)) => TransferState::Failed { reason: format!("{:?}: {}", e.code, e.detail) },
                Ok(_) => TransferState::Failed { reason: "unexpected frame while awaiting consent".into() },
                Err(e) => TransferState::Cancelled { reason: format!("peer closed during consent: {e}") },
            }
        }
        () = &mut consent_deadline => {
            send_reject(&mut send, validated.transfer_id, TransferRejectReason::TimedOut, setup_timeout).await;
            TransferState::Rejected { reason: "TimedOut".into() }
        }
    };

    finalize_transfer_record(&shared, view, final_state).await;
    Ok(())
}

async fn send_error(
    send: &mut IrohSendStream,
    transfer_id: Option<dropsite_protocol::TransferId>,
    code: ErrorCode,
    detail: &str,
    timeout: std::time::Duration,
) {
    let err = TransferMessage::Error(TransferErrorFrame {
        transfer_id,
        code,
        detail: detail.into(),
    });
    let _ = write_cbor_frame_with_timeout(send, &err, MAX_CONTROL_FRAME_BYTES, timeout).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(std::time::Duration::from_millis(250), send.wait_acknowledged()).await;
}
