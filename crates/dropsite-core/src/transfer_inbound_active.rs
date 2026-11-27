use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    MAX_CONTROL_FRAME_BYTES, MAX_TRANSFER_DATA_HEADER_BYTES, ReceiverTransferFsm, TransferCancel,
    TransferCancelReason, TransferDataHeader, TransferId, TransferMessage, TransferReject,
    TransferRejectReason,
};
use dropsite_transfers::{PendingOfferPermit, StreamAdmissionPermit};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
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

    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        send_reject(send, tid, TransferRejectReason::ResourceLimit, setup_timeout).await;
        return TransferState::Rejected {
            reason: "ResourceLimit".into(),
        };
    };
    let Ok(_staging_permit) = shared.budgets.try_reserve_staging_bytes(view.total_bytes) else {
        send_reject(send, tid, TransferRejectReason::InsufficientStorage, setup_timeout).await;
        return TransferState::Rejected {
            reason: "InsufficientStorage".into(),
        };
    };

    let Ok(accept) = fsm.on_local_accept() else {
        return TransferState::Failed {
            reason: "invalid accept state".into(),
        };
    };
    if let Err(e) = write_cbor_frame_with_timeout(
        send,
        &TransferMessage::Accept(accept),
        MAX_CONTROL_FRAME_BYTES,
        setup_timeout,
    )
    .await
    {
        return TransferState::Failed {
            reason: format!("send TransferAccept failed: {e}"),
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

    // Slice 1 gate: hold active/staging permits cleanly until peer cancel, local cancel/revoke,
    // or idle timeout. Slice 2 plugs Ready -> Start -> Bao streaming -> Durable Finalize here.
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            let _ = write_cbor_frame_with_timeout(
                send,
                &TransferMessage::Cancel(TransferCancel { transfer_id: tid, reason }),
                MAX_CONTROL_FRAME_BYTES,
                setup_timeout,
            ).await;
            let _ = send.finish();
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        msg = read_cbor_frame_with_timeout::<TransferMessage>(
            recv,
            MAX_CONTROL_FRAME_BYTES,
            shared.config.transfer_idle_timeout,
        ) => {
            match msg {
                Ok(TransferMessage::Cancel(c)) => TransferState::Cancelled { reason: format!("{:?}", c.reason) },
                Ok(TransferMessage::Error(e)) => TransferState::Failed { reason: format!("{:?}: {}", e.code, e.detail) },
                Ok(_) => TransferState::Failed { reason: "streaming deferred to M1.2 Slice 2".into() },
                Err(CoreError::TimedOut(_)) => TransferState::Failed { reason: "transfer idle timeout".into() },
                Err(e) => TransferState::Cancelled { reason: format!("peer closed: {e}") },
            }
        }
    }
}

/// Handle an inbound unidirectional `STREAM_KIND_TRANSFER_DATA` (`0x05`) stream.
/// Enforces pre-decode trust check and exact session-scoped rendezvous matching; rejects any
/// unsolicited or wrong-session data stream immediately without reading payload bytes.
pub(crate) async fn handle_inbound_transfer_data(
    shared: Arc<RuntimeShared>,
    peer_id: DeviceId,
    h_id: [u8; 32],
    mut recv: IrohRecvStream,
    _admission_permit: StreamAdmissionPermit,
) {
    if !shared.trust.is_trusted(&peer_id).unwrap_or(false) {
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
