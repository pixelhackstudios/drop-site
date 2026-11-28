use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, ReceiverTransferFsm, TransferCancelReason, TransferMessage,
    TransferRejectReason,
};
use dropsite_transfers::{
    StreamAdmissionPermit, ValidatedSingleFileOffer, check_space_budget, same_filesystem,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};
use tokio::sync::oneshot;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_inbound_active::{
    finalize_transfer_record, run_post_consent_receiver, send_protocol_error, send_reject,
    send_transfer_cancel,
};
use crate::transfer_io::{ControlFrameReader, classify_control_read_error};
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{
    TransferDirection, TransferKind, TransferState, TransferView, WireTransferKey,
};
use crate::wire::{
    VerifiedPeerSession, read_cbor_frame_with_timeout, write_cbor_frame_with_timeout,
};

/// Handle an inbound `STREAM_KIND_TRANSFER_CONTROL` (`0x04`) stream.
/// Enforces pre-decode trust check (`INV-SEC-03`), capability gate, atomic trust-synchronized
/// admission (`P1-01`), authoritative FSM validation (`P1-04`), and guaranteed permit cleanup.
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
    if !shared
        .trust_blocking(move |trust| trust.is_trusted(&peer_id))
        .await?
    {
        send_protocol_error(
            &mut send,
            None,
            ErrorCode::NotTrusted,
            "peer device is not trusted",
            setup_timeout,
        )
        .await;
        return Ok(());
    }
    // P2: Reject inbound transfers when single-file transfer capability is disabled in config.
    if !shared.config.advertise_single_file_transfer {
        send_protocol_error(
            &mut send,
            None,
            ErrorCode::UnsupportedCapability,
            "single-file transfer not enabled",
            setup_timeout,
        )
        .await;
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
            send_protocol_error(
                &mut send,
                None,
                ErrorCode::ProtocolViolation,
                "invalid or timed-out transfer offer frame",
                setup_timeout,
            )
            .await;
            return Err(e);
        }
    };
    if msg.validate_bounds().is_err() {
        send_protocol_error(
            &mut send,
            msg.transfer_id(),
            ErrorCode::ProtocolViolation,
            "transfer frame bounds exceeded",
            setup_timeout,
        )
        .await;
        return Ok(());
    }

    let offer = match msg {
        TransferMessage::Offer(o) => o,
        TransferMessage::Resume(frame)
            if verified.supports_file_resume()
                && matches!(
                    frame.message,
                    dropsite_protocol::file_resume_wire::FileResumeMessage::Retry { .. }
                ) =>
        {
            return crate::resume_retry_receive::receive_retry(
                shared,
                verified,
                frame,
                send,
                recv,
                admission_permit,
            )
            .await;
        }
        TransferMessage::Resume(frame)
            if verified.supports_file_resume()
                && matches!(
                    frame.message,
                    dropsite_protocol::file_resume_wire::FileResumeMessage::Intent { .. }
                ) =>
        {
            drop(admission_permit);
            return crate::resume_intent::receive_intent(shared, verified, frame, send, recv).await;
        }
        _ => {
            send_protocol_error(
                &mut send,
                msg.transfer_id(),
                ErrorCode::InvalidStateTransition,
                "expected TransferOffer as first frame",
                setup_timeout,
            )
            .await;
            return Ok(());
        }
    };

    // 3. Validate INV-FS-01 filename and protocol bounds before consent UI.
    let Ok(validated) = ValidatedSingleFileOffer::validate(&verified.h_id, &offer) else {
        send_reject(
            &mut send,
            offer.transfer_id,
            TransferRejectReason::InvalidOffer,
            setup_timeout,
        )
        .await;
        return Ok(());
    };

    // 4. Preflight receive_dir & aggregate free-space floor (off async worker).
    let Some(receive_dir) = shared.config.receive_dir.clone() else {
        send_reject(
            &mut send,
            offer.transfer_id,
            TransferRejectReason::InsufficientStorage,
            setup_timeout,
        )
        .await;
        return Ok(());
    };
    let fs = shared.free_space.clone();
    let Ok(Ok((avail, share_fs))) = tokio::task::spawn_blocking(move || {
        let avail = fs.available_bytes(&receive_dir)?;
        let shared_fs = same_filesystem(&receive_dir, &std::env::temp_dir());
        Ok::<(u64, bool), dropsite_transfers::TransferError>((avail, shared_fs))
    })
    .await
    else {
        send_reject(
            &mut send,
            offer.transfer_id,
            TransferRejectReason::InsufficientStorage,
            setup_timeout,
        )
        .await;
        return Ok(());
    };
    let bsnap = shared.budgets.snapshot();
    let active_staging = bsnap
        .reserved_staging_bytes
        .saturating_sub(bsnap.retained_staging_bytes);
    let reserved = if share_fs {
        active_staging.saturating_add(bsnap.reserved_outboard_bytes)
    } else {
        active_staging
    };
    let floor = shared.budgets.config().min_free_space_bytes;
    if check_space_budget(avail, validated.total_bytes, reserved, floor).is_err() {
        send_reject(
            &mut send,
            offer.transfer_id,
            TransferRejectReason::InsufficientStorage,
            setup_timeout,
        )
        .await;
        return Ok(());
    }

    // 5. Acquire PendingOfferPermit and atomically verify trust + register under `transfer_registry` lock (P1-01).
    let Ok(pending_permit) = shared.budgets.try_acquire_pending_offer(peer_id) else {
        send_reject(
            &mut send,
            offer.transfer_id,
            TransferRejectReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return Ok(());
    };

    let mut fsm = ReceiverTransferFsm::new(verified.h_id);
    if fsm.on_offer(offer).is_err() {
        send_reject(
            &mut send,
            validated.transfer_id,
            TransferRejectReason::InvalidOffer,
            setup_timeout,
        )
        .await;
        return Ok(());
    }

    let local_id = shared
        .next_transfer_local_id
        .fetch_add(1, Ordering::Relaxed);
    let wire_key = WireTransferKey {
        peer_device_id: peer_id,
        session_h_id: verified.h_id,
        transfer_id: validated.transfer_id,
    };
    let (consent_tx, consent_rx) = oneshot::channel();
    // P1-01 & P1-06: Drop registry guard BEFORE matching and awaiting reject network writes.
    let reg_res = {
        let (decision, generation) = shared
            .admission_decision(peer_id, verified.supports_file_resume())
            .await;
        let mut reg = shared.transfer_registry.lock().await;
        let registered = reg.register_inbound_if_trusted(
            wire_key,
            TransferKind::SingleFile,
            local_id,
            consent_tx,
            || decision.trusted(),
        );
        if let (Ok(_), Some(generation)) = (&registered, generation) {
            reg.bind_resume_generation(local_id, generation);
        }
        registered
    };
    let mut cancel_rx = match reg_res {
        Ok(rx) => rx,
        Err(RegisterError::NotTrusted) => {
            send_reject(
                &mut send,
                validated.transfer_id,
                TransferRejectReason::NotTrusted,
                setup_timeout,
            )
            .await;
            return Ok(());
        }
        Err(_) => {
            send_reject(
                &mut send,
                validated.transfer_id,
                TransferRejectReason::DuplicateTransferId,
                setup_timeout,
            )
            .await;
            return Ok(());
        }
    };

    // Hand off pre-offer admission permit now that PendingOfferPermit + registry own this offer.
    drop(admission_permit);

    let tid_hex = validated.transfer_id.to_hex();
    let mut view = TransferView {
        local_id,
        transfer_id_hex: tid_hex.clone(),
        kind: TransferKind::SingleFile,
        direction: TransferDirection::Inbound,
        peer_device_id: peer_id,
        peer_label: verified.remote_cert.device_label.clone(),
        file_name: validated.file_name.as_str().to_owned(),
        total_bytes: validated.total_bytes,
        file_count: None,
        dir_count: None,
        manifest_bytes: None,
        manifest_bytes_transferred: 0,
        dirs_staged: 0,
        prep_entry_index: None,
        bytes_prepared: 0,
        bytes_transferred: 0,
        resume_payload_bytes: None,
        resume_stream_bytes: None,
        resume_id_hex: None,
        resume_fallback: None,
        entries_audited: 0,
        dirs_synced: 0,
        state: TransferState::PendingConsent,
        bao_root_hex: None,
        durability: None,
    };
    let seq = mutate_snapshot(&shared, |st| {
        st.pending_transfer_offers.insert(local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferOfferReceived {
        seq,
        local_id,
        transfer_id_hex: tid_hex,
        kind: TransferKind::SingleFile,
        peer_device_id: peer_id,
        peer_label: view.peer_label.clone(),
        file_name: view.file_name.clone(),
        total_bytes: view.total_bytes,
        file_count: None,
        dir_count: None,
        manifest_bytes: None,
    });

    // 6. Await explicit user consent using a cancellation-safe ControlFrameReader preserved across phases.
    let mut ctrl_rx = ControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES);
    let consent_deadline = tokio::time::sleep(shared.config.transfer_consent_timeout);
    tokio::pin!(consent_deadline);
    let mut consent_rx = consent_rx;

    let final_state = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(&mut send, validated.transfer_id, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        decision = &mut consent_rx => {
            match decision {
                Ok(true) => {
                    run_post_consent_receiver(
                        &shared,
                        verified.negotiated_version,
                        verified.supports_file_resume(),
                        wire_key,
                        &mut fsm,
                        &mut view,
                        pending_permit,
                        &mut send,
                        &mut ctrl_rx,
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
                        let _ = tokio::time::timeout(std::time::Duration::from_millis(250), send.wait_acknowledged()).await;
                    }
                    TransferState::Rejected { reason: "UserDeclined".into() }
                }
                Err(_) => TransferState::Cancelled { reason: "consent channel closed".into() },
            }
        }
        remote = ctrl_rx.next_frame() => {
            match remote {
                Ok(m) => validate_consent_peer_msg(&mut fsm, &m, &mut send, validated.transfer_id, setup_timeout).await,
                Err(e) => classify_control_read_error(e, &mut send, validated.transfer_id, setup_timeout, "consent").await,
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

async fn validate_consent_peer_msg(
    fsm: &mut ReceiverTransferFsm,
    msg: &TransferMessage,
    send: &mut IrohSendStream,
    tid: dropsite_protocol::TransferId,
    timeout: std::time::Duration,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "bounds violation",
            timeout,
        )
        .await;
        return TransferState::Failed {
            reason: format!("ProtocolViolation: {e}"),
        };
    }
    match msg {
        TransferMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled {
                reason: format!("{:?}", c.reason),
            },
            Err(e) => {
                send_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid cancel frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        TransferMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed {
                reason: format!("{:?}: {}", err.code, err.detail),
            },
            Err(e) => {
                send_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid error frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        _ => {
            send_protocol_error(
                send,
                Some(tid),
                ErrorCode::InvalidStateTransition,
                "unexpected frame while awaiting consent",
                timeout,
            )
            .await;
            TransferState::Failed {
                reason: "ProtocolViolation: unexpected frame while awaiting consent".into(),
            }
        }
    }
}
