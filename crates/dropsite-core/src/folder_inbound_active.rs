use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use dropsite_protocol::{
    FolderDataHeader, FolderMessage, FolderOffer, MAX_FOLDER_DATA_HEADER_BYTES, ReceiverFolderFsm,
    TransferCancelReason, TransferRejectReason,
};
use dropsite_transfers::{
    PendingOfferPermit, StreamAdmissionPermit, TransferError, ValidatedFolderOffer,
    folder_estimated_staging_bytes, folder_required_inodes, folder_resume_staging_key,
    same_filesystem,
};
use dropsite_transport::IrohRecvStream;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_inbound_stage::{receive_and_decode_manifest, stage_manifest_directories};
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, check_folder_auth_or_cancel,
    cleanup_staged_folder_async, send_folder_cancel, send_folder_reject,
};
use crate::folder_resume_initial::{InitialFolderResumeIo, discard_resume_on_terminal};
use crate::folder_resume_initial_receive::prepare_receiver;
use crate::folder_stream_recv::run_folder_receiver_streaming;
use crate::state::CoreEvent;
use crate::transfer_io::{ControlWriteAbort, publish_transfer_state};
use crate::transfer_registry::{IncomingDataStream, RegisterError};
use crate::transfer_state::{TransferKind, TransferState, TransferView, WireTransferKey};
use crate::trust_gate::TrustRequirement;
use crate::wire::{VerifiedPeerSession, read_framed_prefix_and_canonical_with_timeout};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_post_consent_folder_receiver(
    shared: &Arc<RuntimeShared>,
    wire_key: WireTransferKey,
    validated: ValidatedFolderOffer,
    resume_offer: Option<FolderOffer>,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    pending_permit: PendingOfferPermit,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let tid = validated.transfer_id;
    let peer_id = view.peer_device_id;

    let Some(receive_dir) = shared.config.receive_dir.clone() else {
        send_folder_reject(
            send,
            tid,
            TransferRejectReason::InsufficientStorage,
            setup_timeout,
        )
        .await;
        return TransferState::Rejected {
            reason: "InsufficientStorage".into(),
        };
    };
    let (Ok(est_bytes), Ok(req_inodes)) = (
        folder_estimated_staging_bytes(
            validated.total_bytes,
            validated.file_count,
            validated.dir_count,
            validated.manifest_bytes,
        ),
        folder_required_inodes(validated.file_count, validated.dir_count),
    ) else {
        send_folder_reject(send, tid, TransferRejectReason::InvalidOffer, setup_timeout).await;
        return TransferState::Rejected {
            reason: "InvalidOffer".into(),
        };
    };
    let fs = shared.free_space.clone();
    let dir_for_space = receive_dir.clone();
    let Ok(Ok((avail, avail_inodes, share_fs))) = tokio::task::spawn_blocking(move || {
        let avail = fs.available_bytes(&dir_for_space)?;
        let avail_inodes = fs.available_inodes(&dir_for_space);
        let shared_fs = same_filesystem(&dir_for_space, &std::env::temp_dir());
        Ok::<(u64, Option<u64>, bool), TransferError>((avail, avail_inodes, shared_fs))
    })
    .await
    else {
        send_folder_reject(
            send,
            tid,
            TransferRejectReason::InsufficientStorage,
            setup_timeout,
        )
        .await;
        return TransferState::Rejected {
            reason: "InsufficientStorage".into(),
        };
    };

    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        send_folder_reject(
            send,
            tid,
            TransferRejectReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Rejected {
            reason: "ResourceLimit".into(),
        };
    };
    let Ok(staging_permit) = shared.budgets.try_reserve_staging_and_inodes(
        est_bytes,
        req_inodes,
        avail,
        avail_inodes,
        share_fs,
    ) else {
        send_folder_reject(
            send,
            tid,
            TransferRejectReason::InsufficientStorage,
            setup_timeout,
        )
        .await;
        return TransferState::Rejected {
            reason: "InsufficientStorage".into(),
        };
    };

    let auth_check = shared
        .check_transfer_authorized(view.local_id, peer_id)
        .await;
    match auth_check {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            send_folder_reject(send, tid, TransferRejectReason::NotTrusted, setup_timeout).await;
            return TransferState::Cancelled {
                reason: "TrustRevoked".into(),
            };
        }
        Err(RegisterError::Cancelled(r)) => {
            send_folder_cancel(send, tid, r, setup_timeout).await;
            return TransferState::Cancelled {
                reason: format!("{r:?}"),
            };
        }
        Err(_) => {
            return TransferState::Cancelled {
                reason: "transfer no longer active".into(),
            };
        }
    }

    let Ok(accept) = fsm.on_local_accept() else {
        return TransferState::Failed {
            reason: "invalid folder accept state".into(),
        };
    };
    if let Err(abort) = send
        .write_cbor_cancellable(&FolderMessage::Accept(accept), setup_timeout, cancel_rx)
        .await
    {
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                reason: format!("{r:?}"),
            },
            ControlWriteAbort::Error(e) => TransferState::Failed {
                reason: format!("send FolderAccept failed: {e}"),
            },
        };
    }
    drop(pending_permit);

    view.state = TransferState::Preparing;
    let seq = mutate_snapshot(shared, |st| {
        st.pending_transfer_offers.remove(&view.local_id);
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
        seq,
        local_id: view.local_id,
        transfer_id_hex: view.transfer_id_hex.clone(),
        state: TransferState::Preparing,
    });

    let manifest =
        match receive_and_decode_manifest(shared, validated, fsm, view, send, ctrl_rx, cancel_rx)
            .await
        {
            Ok(m) => Arc::new(m),
            Err(term) => return term,
        };

    if let Some(term) =
        check_folder_auth_or_cancel(shared, view.local_id, peer_id, send, tid, setup_timeout).await
    {
        return term;
    }

    // P1-02: Reuse Core's process-shared ConfinedReceiveRoot so EmergencyCleanupAllowance and
    // persistent handles remain aggregate-bounded across all concurrent transfers and recovery.
    let recv_root = match shared.get_or_open_receive_root().await {
        Ok(Some(r)) => r,
        Ok(None) => {
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Failed {
                reason: "receive_dir not configured".into(),
            };
        }
        Err(e) => {
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Failed {
                reason: format!("open receive root failed: {e}"),
            };
        }
    };

    let (Ok(td_permit), Ok(tree_permit), Ok(lock_permit)) = (
        shared.budgets.try_acquire_open_file(),
        shared.budgets.try_acquire_open_file(),
        shared.budgets.try_acquire_open_file(),
    ) else {
        send_folder_cancel(
            send,
            tid,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "OpenFileLimit".into(),
        };
    };
    let mut key_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut key_bytes);
    let nonce = hex::encode(key_bytes);
    let staging_key = if resume_offer.is_some() {
        match folder_resume_staging_key(shared.identity.device_id(), &nonce) {
            Ok(key) => key,
            Err(_) => {
                send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                    .await;
                return TransferState::Failed {
                    reason: "invalid generated folder staging key".into(),
                };
            }
        }
    } else {
        nonce
    };

    let stage_open = tokio::task::spawn_blocking({
        let root_c = recv_root.clone();
        let sk = staging_key.clone();
        move || root_c.create_staged_folder_transfer(&sk, td_permit, tree_permit, lock_permit)
    })
    .await;
    let staged = match stage_open {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Failed {
                reason: format!("folder staging setup failed: {e}"),
            };
        }
        Err(e) => {
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Failed {
                reason: format!("folder staging worker panicked: {e}"),
            };
        }
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let staged = match stage_manifest_directories(
        shared,
        &recv_root,
        staged,
        &manifest,
        fsm,
        view,
        tid,
        send,
        ctrl_rx,
        cancel_rx,
        &cancel_flag,
    )
    .await
    {
        Ok(s) => s,
        Err(term) => return term,
    };

    let mut data_rx = None;
    if resume_offer.is_none() {
        data_rx = Some(
            shared
                .transfer_registry
                .lock()
                .await
                .register_data_rendezvous(wire_key, TransferKind::Folder),
        );
    }
    let Ok(start) = fsm.on_local_start() else {
        cleanup_staged_folder_async(shared, recv_root, staged).await;
        return TransferState::Failed {
            reason: "invalid folder receiver start transition".into(),
        };
    };
    if let Err(abort) = send
        .write_cbor_cancellable(&FolderMessage::Start(start), setup_timeout, cancel_rx)
        .await
    {
        cleanup_staged_folder_async(shared, recv_root, staged).await;
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                reason: format!("{r:?}"),
            },
            ControlWriteAbort::Error(e) => TransferState::Failed {
                reason: format!("send FolderStart failed: {e}"),
            },
        };
    }

    let staged = Arc::new(staged);
    let (resume, reply) = if let Some(offer) = resume_offer {
        let mut io = InitialFolderResumeIo {
            shared,
            key: wire_key,
            send,
            recv: ctrl_rx,
            cancel: cancel_rx,
        };
        match prepare_receiver(
            &mut io,
            view,
            &offer,
            recv_root.clone(),
            staged.clone(),
            manifest.clone(),
            (avail, avail_inodes, share_fs),
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(term) => {
                crate::folder_stream_recv::release_stage(shared, recv_root, staged, None, true)
                    .await;
                return term;
            }
        }
    } else {
        (None, None)
    };
    let (resume, ownership, _ordinary_space) = match resume {
        Some((resume, extra)) => {
            let ownership = crate::folder_resume_retained::InitialFolderResumeOwnership {
                record: resume.record.clone(),
                storage: vec![staging_permit, extra],
            };
            view.resume_id_hex = Some(hex::encode(resume.record.commitment.id.0));
            (Some(resume), Some(ownership), None)
        }
        None => (None, None, Some(staging_permit)),
    };
    let data_rx = match data_rx {
        Some(rx) => rx,
        None => shared
            .transfer_registry
            .lock()
            .await
            .register_data_rendezvous(wire_key, TransferKind::Folder),
    };
    #[cfg(test)]
    if resume.is_some()
        && shared
            .config
            .before_folder_resume_ack
            .as_ref()
            .is_some_and(|hook| !hook())
    {
        send.reset(4);
        crate::folder_stream_recv::release_stage(shared, recv_root, staged, ownership, false).await;
        return TransferState::Failed {
            reason: "interrupted before folder resume acknowledgment".into(),
        };
    }
    if let Some(message) = reply {
        let mut io = InitialFolderResumeIo {
            shared,
            key: wire_key,
            send,
            recv: ctrl_rx,
            cancel: cancel_rx,
        };
        if let Err(term) = io.write(message).await {
            let delete = resume.is_none() || discard_resume_on_terminal(&term);
            crate::folder_stream_recv::release_stage(shared, recv_root, staged, ownership, delete)
                .await;
            return term;
        }
    }

    publish_transfer_state(shared, view, TransferState::Streaming).await;
    run_folder_receiver_streaming(
        shared,
        recv_root,
        staged,
        manifest,
        fsm,
        view,
        tid,
        send,
        ctrl_rx,
        data_rx,
        cancel_rx,
        cancel_flag,
        resume,
        ownership,
    )
    .await
}

/// Handle an inbound unidirectional `STREAM_KIND_FOLDER_DATA` (`0x07`) stream.
pub(crate) async fn handle_inbound_folder_data(
    shared: Arc<RuntimeShared>,
    verified: VerifiedPeerSession,
    mut recv: IrohRecvStream,
    _admission_permit: StreamAdmissionPermit,
) {
    let peer_id = verified.remote_cert.device_id;
    if !shared.config.advertise_folder_transfer
        || !verified.supports_folder_transfer()
        || !shared
            .trust_decision(peer_id, TrustRequirement::Member)
            .await
            .trusted()
    {
        let _ = recv.stop(1);
        return;
    }
    let Ok((hdr, header_frame)) =
        read_framed_prefix_and_canonical_with_timeout::<FolderDataHeader>(
            &mut recv,
            MAX_FOLDER_DATA_HEADER_BYTES,
            shared.config.stream_setup_timeout,
        )
        .await
    else {
        let _ = recv.stop(2);
        return;
    };
    if hdr.validate_bounds().is_err() {
        let _ = recv.stop(2);
        return;
    }
    let key = WireTransferKey {
        peer_device_id: peer_id,
        session_h_id: verified.h_id,
        transfer_id: hdr.transfer_id,
    };
    let waiter = shared
        .transfer_registry
        .lock()
        .await
        .take_data_rendezvous(&key, TransferKind::Folder);
    match waiter {
        Some(tx) => {
            let _ = tx.send(IncomingDataStream::Folder {
                header_frame,
                stream: recv,
            });
        }
        None => {
            tracing::warn!(
                peer = %peer_id.short_hex(),
                transfer = %hdr.transfer_id.short_hex(),
                "rejecting unsolicited, wrong-session, or wrong-kind folder data stream"
            );
            let _ = recv.stop(3);
        }
    }
}
