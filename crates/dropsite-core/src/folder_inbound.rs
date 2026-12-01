use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::{
    ErrorCode, FolderMessage, MAX_CONTROL_FRAME_BYTES, ReceiverFolderFsm, TransferCancelReason,
    TransferRejectReason,
};
use dropsite_transfers::{
    StreamAdmissionPermit, TransferError, ValidatedFolderOffer, check_inode_budget,
    check_space_budget, folder_estimated_staging_bytes, folder_required_inodes, same_filesystem,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};
use tokio::sync::oneshot;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_inbound_active::run_post_consent_folder_receiver;
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, classify_folder_read_error,
    handle_terminal_or_bad_folder_recv_msg, send_folder_cancel, send_folder_protocol_error,
    send_folder_reject,
};
use crate::folder_wire::is_budget_error;
use crate::state::CoreEvent;
use crate::transfer_inbound_active::finalize_transfer_record;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{
    TransferDirection, TransferKind, TransferState, TransferView, WireTransferKey,
};
use crate::wire::VerifiedPeerSession;

/// Handle an inbound `STREAM_KIND_FOLDER_CONTROL` (`0x06`) stream (`PROTOCOL.md` §6).
pub(crate) async fn handle_inbound_folder_control(
    shared: Arc<RuntimeShared>,
    verified: VerifiedPeerSession,
    raw_send: IrohSendStream,
    recv: IrohRecvStream,
    admission_permit: StreamAdmissionPermit,
) -> Result<(), CoreError> {
    let peer_id = verified.remote_cert.device_id;
    let setup_timeout = shared.config.stream_setup_timeout;
    let mut send = FolderControlFrameWriter::new(raw_send, MAX_CONTROL_FRAME_BYTES);
    let mut ctrl_rx =
        FolderControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES, shared.budgets.clone());

    if !shared
        .trust_blocking(move |trust| trust.is_trusted(&peer_id))
        .await?
    {
        send_folder_protocol_error(
            &mut send,
            None,
            ErrorCode::NotTrusted,
            "peer device is not trusted",
            setup_timeout,
        )
        .await;
        return Ok(());
    }
    if !shared.config.advertise_folder_transfer || !verified.supports_folder_transfer() {
        send_folder_protocol_error(
            &mut send,
            None,
            ErrorCode::UnsupportedCapability,
            "folder transfer capability not mutually negotiated",
            setup_timeout,
        )
        .await;
        return Ok(());
    }

    let offer_frame = match ctrl_rx
        .next_frame_with_timeout(shared.config.transfer_offer_timeout)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            if is_budget_error(&e) {
                send_folder_protocol_error(
                    &mut send,
                    None,
                    ErrorCode::TransferBusy,
                    "manifest memory budget exceeded reading folder offer",
                    setup_timeout,
                )
                .await;
                return Ok(());
            }
            send_folder_protocol_error(
                &mut send,
                None,
                ErrorCode::ProtocolViolation,
                "invalid or timed-out folder offer frame",
                setup_timeout,
            )
            .await;
            return Err(e);
        }
    };
    if offer_frame.msg.validate_bounds().is_err() {
        send_folder_protocol_error(
            &mut send,
            offer_frame.msg.transfer_id(),
            ErrorCode::ProtocolViolation,
            "folder frame bounds exceeded",
            setup_timeout,
        )
        .await;
        return Ok(());
    }
    if verified.supports_folder_resume()
        && let FolderMessage::Resume(frame) = offer_frame.msg
    {
        drop(offer_frame._permit);
        return crate::folder_resume_retry::receive(
            shared,
            verified,
            frame,
            send,
            ctrl_rx,
            admission_permit,
        )
        .await;
    }
    let FolderMessage::Offer(offer) = offer_frame.msg else {
        send_folder_protocol_error(
            &mut send,
            offer_frame.msg.transfer_id(),
            ErrorCode::InvalidStateTransition,
            "expected FolderOffer as first frame",
            setup_timeout,
        )
        .await;
        return Ok(());
    };
    let _offer_permit = offer_frame._permit;

    let validated =
        match ValidatedFolderOffer::validate(&verified.h_id, &offer, shared.budgets.config()) {
            Ok(v) => v,
            Err(TransferError::BudgetExceeded(_)) => {
                send_folder_reject(
                    &mut send,
                    offer.transfer_id,
                    TransferRejectReason::ResourceLimit,
                    setup_timeout,
                )
                .await;
                return Ok(());
            }
            Err(_) => {
                send_folder_reject(
                    &mut send,
                    offer.transfer_id,
                    TransferRejectReason::InvalidOffer,
                    setup_timeout,
                )
                .await;
                return Ok(());
            }
        };

    if let Some(reject_reason) = preflight_folder_storage(&shared, &validated).await {
        send_folder_reject(&mut send, offer.transfer_id, reject_reason, setup_timeout).await;
        return Ok(());
    }

    let Ok(pending_permit) = shared.budgets.try_acquire_pending_offer(peer_id) else {
        send_folder_reject(
            &mut send,
            offer.transfer_id,
            TransferRejectReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return Ok(());
    };
    let mut fsm = ReceiverFolderFsm::new(verified.h_id);
    let resume_offer = verified.supports_folder_resume().then(|| offer.clone());
    if fsm.on_offer(offer).is_err() {
        send_folder_reject(
            &mut send,
            validated.transfer_id,
            TransferRejectReason::InvalidOffer,
            setup_timeout,
        )
        .await;
        return Ok(());
    }
    drop(_offer_permit);

    let local_id = shared
        .next_transfer_local_id
        .fetch_add(1, Ordering::Relaxed);
    let wire_key = WireTransferKey {
        peer_device_id: peer_id,
        session_h_id: verified.h_id,
        transfer_id: validated.transfer_id,
    };
    let (consent_tx, consent_rx) = oneshot::channel();
    let reg_res = {
        let (decision, generation) = shared
            .admission_decision(peer_id, verified.supports_folder_resume())
            .await;
        let mut reg = shared.transfer_registry.lock().await;
        let registered = reg.register_inbound_if_trusted(
            wire_key,
            TransferKind::Folder,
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
            send_folder_reject(
                &mut send,
                validated.transfer_id,
                TransferRejectReason::NotTrusted,
                setup_timeout,
            )
            .await;
            return Ok(());
        }
        Err(_) => {
            send_folder_reject(
                &mut send,
                validated.transfer_id,
                TransferRejectReason::DuplicateTransferId,
                setup_timeout,
            )
            .await;
            return Ok(());
        }
    };
    drop(admission_permit);

    let tid_hex = validated.transfer_id.to_hex();
    let mut view = TransferView {
        local_id,
        transfer_id_hex: tid_hex.clone(),
        kind: TransferKind::Folder,
        direction: TransferDirection::Inbound,
        peer_device_id: peer_id,
        peer_label: verified.remote_cert.device_label.clone(),
        file_name: validated.root_name.as_str().to_owned(),
        total_bytes: validated.total_bytes,
        file_count: Some(validated.file_count),
        dir_count: Some(validated.dir_count),
        manifest_bytes: Some(validated.manifest_bytes),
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
        kind: TransferKind::Folder,
        peer_device_id: peer_id,
        peer_label: view.peer_label.clone(),
        file_name: view.file_name.clone(),
        total_bytes: view.total_bytes,
        file_count: Some(validated.file_count),
        dir_count: Some(validated.dir_count),
        manifest_bytes: Some(validated.manifest_bytes),
    });

    let consent_deadline = tokio::time::sleep(shared.config.transfer_consent_timeout);
    tokio::pin!(consent_deadline);
    let mut consent_rx = consent_rx;

    let final_state = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_folder_cancel(&mut send, validated.transfer_id, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        decision = &mut consent_rx => match decision {
            Ok(true) => {
                run_post_consent_folder_receiver(
                    &shared, wire_key, validated, resume_offer, &mut fsm, &mut view, pending_permit,
                    &mut send, &mut ctrl_rx, &mut cancel_rx,
                )
                .await
            }
            Ok(false) => {
                if let Ok(r) = fsm.on_local_reject(TransferRejectReason::UserDeclined) {
                    send.write_terminal_and_finish(&FolderMessage::Reject(r), setup_timeout).await;
                }
                TransferState::Rejected { reason: "UserDeclined".into() }
            }
            Err(_) => TransferState::Cancelled { reason: "consent channel closed".into() },
        },
        remote = ctrl_rx.next_frame() => match remote {
            Ok(f) => handle_terminal_or_bad_folder_recv_msg(&mut fsm, &f.msg, &mut send, validated.transfer_id, setup_timeout, "consent").await,
            Err(e) => classify_folder_read_error(e, &mut send, validated.transfer_id, setup_timeout, "consent").await,
        },
        () = &mut consent_deadline => {
            send_folder_reject(&mut send, validated.transfer_id, TransferRejectReason::TimedOut, setup_timeout).await;
            TransferState::Rejected { reason: "TimedOut".into() }
        }
    };

    finalize_transfer_record(&shared, view, final_state).await;
    Ok(())
}

async fn preflight_folder_storage(
    shared: &Arc<RuntimeShared>,
    validated: &ValidatedFolderOffer,
) -> Option<TransferRejectReason> {
    let (Ok(est_bytes), Ok(req_inodes)) = (
        folder_estimated_staging_bytes(
            validated.total_bytes,
            validated.file_count,
            validated.dir_count,
            validated.manifest_bytes,
        ),
        folder_required_inodes(validated.file_count, validated.dir_count),
    ) else {
        return Some(TransferRejectReason::InvalidOffer);
    };
    let Some(receive_dir) = shared.config.receive_dir.clone() else {
        return Some(TransferRejectReason::InsufficientStorage);
    };
    let fs = shared.free_space.clone();
    let Ok(Ok((avail, avail_inodes, share_fs))) = tokio::task::spawn_blocking(move || {
        let avail = fs.available_bytes(&receive_dir)?;
        let avail_inodes = fs.available_inodes(&receive_dir);
        let shared_fs = same_filesystem(&receive_dir, &std::env::temp_dir());
        Ok::<(u64, Option<u64>, bool), TransferError>((avail, avail_inodes, shared_fs))
    })
    .await
    else {
        return Some(TransferRejectReason::InsufficientStorage);
    };
    let bsnap = shared.budgets.snapshot();
    let active_staging_bytes = bsnap
        .reserved_staging_bytes
        .saturating_sub(bsnap.retained_staging_bytes);
    let active_staging_inodes = bsnap
        .reserved_staging_inodes
        .saturating_sub(bsnap.retained_staging_inodes);
    let reserved_bytes = if share_fs {
        active_staging_bytes.saturating_add(bsnap.reserved_outboard_bytes)
    } else {
        active_staging_bytes
    };
    if check_space_budget(
        avail,
        est_bytes,
        reserved_bytes,
        shared.budgets.config().min_free_space_bytes,
    )
    .is_err()
    {
        return Some(TransferRejectReason::InsufficientStorage);
    }
    if let Some(ai) = avail_inodes {
        let reserved_inodes = if share_fs {
            active_staging_inodes.saturating_add(bsnap.reserved_outboard_inodes)
        } else {
            active_staging_inodes
        };
        if check_inode_budget(
            ai,
            req_inodes,
            reserved_inodes,
            shared.budgets.config().min_free_inodes,
        )
        .is_err()
        {
            return Some(TransferRejectReason::InsufficientStorage);
        }
    }
    None
}
