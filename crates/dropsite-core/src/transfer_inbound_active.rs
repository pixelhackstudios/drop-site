use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, MAX_TRANSFER_DATA_HEADER_BYTES, ReceiverTransferFsm,
    TransferCancel, TransferCancelReason, TransferDataHeader, TransferErrorFrame, TransferId,
    TransferMessage, TransferReject, TransferRejectReason,
};
use dropsite_transfers::{PendingOfferPermit, StreamAdmissionPermit, same_filesystem};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{
    TransferState, TransferView, WireTransferKey, record_terminal_transfer,
};
use crate::wire::{read_cbor_frame_with_timeout, write_cbor_frame_with_timeout};

pub(crate) async fn run_post_consent_receiver(
    shared: &Arc<RuntimeShared>,
    fsm: &mut ReceiverTransferFsm,
    view: &mut TransferView,
    pending_permit: PendingOfferPermit,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let tid = TransferId::from_hex(&view.transfer_id_hex).expect("internal transfer_id hex valid");
    let peer_id = view.peer_device_id;

    // P1-02: Query live free space off async workers (never holding registry lock across I/O)
    // and atomically reserve staging space against aggregate reservations + free-space floor.
    let Some(receive_dir) = shared.config.receive_dir.clone() else {
        send_reject(send, tid, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return TransferState::Rejected { reason: "InsufficientStorage".into() };
    };
    let fs = shared.free_space.clone();
    let avail_and_shared = tokio::task::spawn_blocking(move || {
        let avail = fs.available_bytes(&receive_dir)?;
        let shared_fs = same_filesystem(&receive_dir, &std::env::temp_dir());
        Ok::<(u64, bool), dropsite_transfers::TransferError>((avail, shared_fs))
    })
    .await;
    let Ok(Ok((avail, share_fs))) = avail_and_shared else {
        send_reject(send, tid, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return TransferState::Rejected { reason: "InsufficientStorage".into() };
    };

    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        send_reject(send, tid, TransferRejectReason::ResourceLimit, setup_timeout).await;
        return TransferState::Rejected { reason: "ResourceLimit".into() };
    };
    let Ok(_staging_permit) =
        shared.budgets.try_reserve_staging_with_space(view.total_bytes, avail, share_fs)
    else {
        send_reject(send, tid, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return TransferState::Rejected { reason: "InsufficientStorage".into() };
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
            return TransferState::Cancelled { reason: "TrustRevoked".into() };
        }
        Err(RegisterError::Cancelled(reason)) => {
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        Err(_) => return TransferState::Cancelled { reason: "transfer no longer active".into() },
    }

    let Ok(accept) = fsm.on_local_accept() else {
        return TransferState::Failed { reason: "invalid accept state".into() };
    };
    let accept_msg = TransferMessage::Accept(accept);
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        res = write_cbor_frame_with_timeout(
            send,
            &accept_msg,
            MAX_CONTROL_FRAME_BYTES,
            setup_timeout,
        ) => {
            if let Err(e) = res {
                return TransferState::Failed { reason: format!("send TransferAccept failed: {e}") };
            }
        }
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

    // Slice 1 gate: validate every peer control frame through `fsm` (P1-04).
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        msg = read_cbor_frame_with_timeout::<TransferMessage>(
            recv,
            MAX_CONTROL_FRAME_BYTES,
            shared.config.transfer_idle_timeout,
        ) => {
            match msg {
                Ok(m) => validate_post_consent_peer_msg(fsm, &m, send, tid, setup_timeout).await,
                Err(CoreError::TimedOut(_)) => TransferState::Failed { reason: "transfer idle timeout".into() },
                Err(e) => TransferState::Cancelled { reason: format!("peer closed: {e}") },
            }
        }
    }
}

async fn validate_post_consent_peer_msg(
    fsm: &mut ReceiverTransferFsm,
    msg: &TransferMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", timeout).await;
        return TransferState::Failed {
            reason: format!("ProtocolViolation: {e}"),
        };
    }
    match msg {
        TransferMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled { reason: format!("{:?}", c.reason) },
            Err(e) => {
                send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid cancel frame", timeout).await;
                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
            }
        },
        TransferMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed { reason: format!("{:?}: {}", err.code, err.detail) },
            Err(e) => {
                send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid error frame", timeout).await;
                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
            }
        },
        _ => {
            send_protocol_error(send, Some(tid), ErrorCode::InvalidStateTransition, "unexpected frame in Preparing", timeout).await;
            TransferState::Failed { reason: "ProtocolViolation: unexpected frame in Preparing".into() }
        }
    }
}

/// Handle an inbound unidirectional `STREAM_KIND_TRANSFER_DATA` (`0x05`) stream.
pub(crate) async fn handle_inbound_transfer_data(
    shared: Arc<RuntimeShared>,
    peer_id: DeviceId,
    h_id: [u8; 32],
    mut recv: IrohRecvStream,
    _admission_permit: StreamAdmissionPermit,
) {
    if !shared.config.advertise_single_file_transfer || !shared.trust.is_trusted(&peer_id).unwrap_or(false) {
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
    let waiter = shared.transfer_registry.lock().await.take_data_rendezvous(&key);
    match waiter {
        Some(tx) => {
            let _ = tx.send(recv);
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
    let msg = TransferMessage::Reject(TransferReject { transfer_id, reason });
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
        &TransferMessage::Cancel(TransferCancel { transfer_id, reason }),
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
        state: final_state,
    });
}
