use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, MAX_TRANSFER_DATA_HEADER_BYTES, ReceiverTransferFsm,
    TransferCancel, TransferCancelReason, TransferDataHeader, TransferErrorFrame, TransferId,
    TransferMessage, TransferReject, TransferRejectReason,
};
use dropsite_transfers::{
    PendingOfferPermit, RESUME_STAGING_OVERHEAD_INODES, SINGLE_FILE_STAGING_OVERHEAD_INODES,
    StreamAdmissionPermit, resume_staging_charge, same_filesystem,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_io::{ControlFrameReader, ControlWriteAbort, write_control_cancellable};
use crate::transfer_registry::{IncomingDataStream, RegisterError};
use crate::transfer_state::{
    TransferKind, TransferState, TransferView, WireTransferKey, record_terminal_transfer,
};
use crate::transfer_stream_recv::run_receiver_streaming;
use crate::wire::{read_cbor_frame_with_timeout, write_cbor_frame_with_timeout};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_post_consent_receiver(
    shared: &Arc<RuntimeShared>,
    negotiated_version: u16,
    resume_enabled: bool,
    wire_key: WireTransferKey,
    fsm: &mut ReceiverTransferFsm,
    view: &mut TransferView,
    pending_permit: PendingOfferPermit,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let tid = TransferId::from_hex(&view.transfer_id_hex).expect("internal transfer_id hex valid");
    let peer_id = view.peer_device_id;

    // P1-02: Query live free space off async workers and atomically reserve staging space.
    let Some(receive_dir) = shared.config.receive_dir.clone() else {
        send_reject(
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
    let fs = shared.free_space.clone();
    let dir_for_space = receive_dir.clone();
    let avail_and_shared = tokio::task::spawn_blocking(move || {
        let avail = fs.available_bytes(&dir_for_space)?;
        let avail_inodes = fs.available_inodes(&dir_for_space);
        let shared_fs = same_filesystem(&dir_for_space, &std::env::temp_dir());
        Ok::<(u64, Option<u64>, bool), dropsite_transfers::TransferError>((
            avail,
            avail_inodes,
            shared_fs,
        ))
    })
    .await;
    let Ok(Ok((avail, avail_inodes, share_fs))) = avail_and_shared else {
        send_reject(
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
        send_reject(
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
    let staging_bytes = if resume_enabled {
        match resume_staging_charge(view.total_bytes) {
            Ok(bytes) => bytes,
            Err(_) => {
                send_reject(
                    send,
                    tid,
                    TransferRejectReason::InsufficientStorage,
                    setup_timeout,
                )
                .await;
                return TransferState::Rejected {
                    reason: "InsufficientStorage".into(),
                };
            }
        }
    } else {
        view.total_bytes
    };
    let staging_inodes = if resume_enabled {
        RESUME_STAGING_OVERHEAD_INODES
    } else {
        SINGLE_FILE_STAGING_OVERHEAD_INODES
    };
    let Ok(staging_permit) = shared.budgets.try_reserve_staging_and_inodes(
        staging_bytes,
        staging_inodes,
        avail,
        avail_inodes,
        share_fs,
    ) else {
        send_reject(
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

    // P1-01 & P1-07: Serialized activation boundary AFTER async free-space I/O and resource
    // reservation, immediately before sending TransferAccept (guard dropped before any await).
    let auth_check = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(view.local_id, || {
            shared.trust.is_trusted(&peer_id).unwrap_or(false)
        })
    };
    match auth_check {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            send_reject(send, tid, TransferRejectReason::NotTrusted, setup_timeout).await;
            return TransferState::Cancelled {
                reason: "TrustRevoked".into(),
            };
        }
        Err(RegisterError::Cancelled(reason)) => {
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled {
                reason: format!("{reason:?}"),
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
            reason: "invalid accept state".into(),
        };
    };
    let accept_msg = TransferMessage::Accept(accept);
    if let Err(abort) = write_control_cancellable(send, &accept_msg, setup_timeout, cancel_rx).await
    {
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                reason: format!("{r:?}"),
            },
            ControlWriteAbort::Error(e) => TransferState::Failed {
                reason: format!("send TransferAccept failed: {e}"),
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

    run_receiver_streaming(
        shared,
        negotiated_version,
        resume_enabled,
        staging_permit,
        wire_key,
        fsm,
        view,
        tid,
        send,
        ctrl_rx,
        cancel_rx,
    )
    .await
}

/// Handle an inbound unidirectional `STREAM_KIND_TRANSFER_DATA` (`0x05`) stream.
pub(crate) async fn handle_inbound_transfer_data(
    shared: Arc<RuntimeShared>,
    peer_id: DeviceId,
    h_id: [u8; 32],
    mut recv: IrohRecvStream,
    _admission_permit: StreamAdmissionPermit,
) {
    if !shared.config.advertise_single_file_transfer
        || !shared.trust.is_trusted(&peer_id).unwrap_or(false)
    {
        let _ = recv.stop(1);
        return;
    }
    let Ok(hdr) = read_cbor_frame_with_timeout::<TransferDataHeader>(
        &mut recv,
        MAX_TRANSFER_DATA_HEADER_BYTES,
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
        session_h_id: h_id,
        transfer_id: hdr.transfer_id,
    };
    let waiter = shared
        .transfer_registry
        .lock()
        .await
        .take_data_rendezvous(&key, TransferKind::SingleFile);
    match waiter {
        Some(tx) => {
            let _ = tx.send(IncomingDataStream::SingleFile(recv));
        }
        None => {
            tracing::warn!(
                peer = %peer_id.short_hex(),
                transfer = %hdr.transfer_id.short_hex(),
                "rejecting unsolicited or wrong-session transfer data stream"
            );
            let _ = recv.stop(3);
        }
    }
}

pub(crate) async fn send_reject(
    send: &mut IrohSendStream,
    transfer_id: TransferId,
    reason: TransferRejectReason,
    timeout: Duration,
) {
    let msg = TransferMessage::Reject(TransferReject {
        transfer_id,
        reason,
    });
    let _ = write_cbor_frame_with_timeout(send, &msg, MAX_CONTROL_FRAME_BYTES, timeout).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
}

pub(crate) async fn send_transfer_cancel(
    send: &mut IrohSendStream,
    transfer_id: TransferId,
    reason: TransferCancelReason,
    timeout: Duration,
) {
    let _ = write_cbor_frame_with_timeout(
        send,
        &TransferMessage::Cancel(TransferCancel {
            transfer_id,
            reason,
        }),
        MAX_CONTROL_FRAME_BYTES,
        timeout,
    )
    .await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
}

pub(crate) async fn send_protocol_error(
    send: &mut IrohSendStream,
    transfer_id: Option<TransferId>,
    code: ErrorCode,
    detail: &str,
    timeout: Duration,
) {
    let err = TransferMessage::Error(TransferErrorFrame {
        transfer_id,
        code,
        detail: detail.into(),
    });
    let _ = write_cbor_frame_with_timeout(send, &err, MAX_CONTROL_FRAME_BYTES, timeout).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
}

pub(crate) async fn finalize_transfer_record(
    shared: &Arc<RuntimeShared>,
    mut view: TransferView,
    final_state: TransferState,
) {
    let local_id = view.local_id;
    let tid_hex = view.transfer_id_hex.clone();
    let kind = view.kind;
    view.state = final_state.clone();
    shared.transfer_registry.lock().await.unregister(local_id);
    let mut terminal_seq = 0u64;
    let seq = mutate_snapshot(shared, |st| {
        terminal_seq = record_terminal_transfer(st, view);
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferTerminal {
        seq,
        terminal_seq,
        local_id,
        transfer_id_hex: tid_hex,
        kind,
        state: final_state,
    });
}
