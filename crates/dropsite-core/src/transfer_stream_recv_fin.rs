use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, ReceiverTransferFsm, TransferCancelReason, TransferId,
    TransferMessage,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizeOutcome, StagedTransfer, finalize_transfer_durable,
};
use dropsite_transport::IrohSendStream;
use tokio::sync::watch;

use crate::engine::RuntimeShared;
use crate::transfer_inbound_active::{send_protocol_error, send_transfer_cancel};
use crate::transfer_io::publish_transfer_state;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::write_cbor_frame_with_timeout;

/// Phase 4 durable atomic finalization respecting the pre-commit vs post-commit boundary.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_receiver_finalize(
    shared: &Arc<RuntimeShared>,
    recv_root: Arc<ConfinedReceiveRoot>,
    staged: StagedTransfer,
    bao_root: [u8; 32],
    fsm: &mut ReceiverTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    cancel_flag: Arc<AtomicBool>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let tid_hex = view.transfer_id_hex.clone();

    if fsm.on_payload_verified().is_err() {
        drop(staged);
        cleanup_staging_async(recv_root, tid_hex).await;
        return TransferState::Failed { reason: "invalid receiver finalizing transition".into() };
    }
    view.bytes_transferred = view.total_bytes;
    publish_transfer_state(shared, view, TransferState::Finalizing).await;

    if let Some(term) = check_auth_or_cancel(shared, view.local_id, view.peer_device_id, send, tid, setup_timeout).await {
        drop(staged);
        cleanup_staging_async(recv_root, tid_hex).await;
        return term;
    }

    let desired_name = view.file_name.clone();
    let total_bytes = view.total_bytes;
    let mut fin_task = tokio::task::spawn_blocking({
        let rr = recv_root.clone();
        let cf = cancel_flag.clone();
        move || finalize_transfer_durable(&rr, staged, &desired_name, total_bytes, bao_root, &cf)
    });
    let fin_res = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            cancel_flag.store(true, Ordering::SeqCst);
            fin_task.await
        }
        res = &mut fin_task => res,
    };

    match fin_res {
        Ok(Ok(FinalizeOutcome::DurablyCompleted { final_name })) => {
            if let Ok(complete) = fsm.on_durably_finalized() {
                let _ = write_cbor_frame_with_timeout(
                    send,
                    &TransferMessage::Complete(complete),
                    MAX_CONTROL_FRAME_BYTES,
                    setup_timeout,
                )
                .await;
                let _ = send.finish();
                let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
            }
            TransferState::Completed { final_name }
        }
        Ok(Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name, reason })) => {
            // File committed on disk; NEVER send TransferComplete and NEVER delete recovery record!
            let _ = send.reset(9);
            TransferState::FinalizedDurabilityUncertain { final_name, reason }
        }
        Ok(Ok(FinalizeOutcome::CancelledBeforeCommit)) => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        Ok(Err(e)) => {
            cleanup_staging_async(recv_root, tid_hex).await;
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            TransferState::Failed { reason: format!("finalization failed: {e}") }
        }
        Err(e) => {
            cleanup_staging_async(recv_root, tid_hex).await;
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            TransferState::Failed { reason: format!("finalization worker panicked: {e}") }
        }
    }
}

pub(crate) async fn check_auth_or_cancel(
    shared: &Arc<RuntimeShared>,
    local_id: u64,
    peer_id: DeviceId,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
) -> Option<TransferState> {
    let auth = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(local_id, || shared.trust.is_trusted(&peer_id).unwrap_or(false))
    };
    match auth {
        Ok(()) => None,
        Err(RegisterError::NotTrusted) => {
            send_transfer_cancel(send, tid, TransferCancelReason::TrustRevoked, timeout).await;
            Some(TransferState::Cancelled { reason: "TrustRevoked".into() })
        }
        Err(RegisterError::Cancelled(r)) => {
            send_transfer_cancel(send, tid, r, timeout).await;
            Some(TransferState::Cancelled { reason: format!("{r:?}") })
        }
        Err(_) => Some(TransferState::Cancelled { reason: "transfer unregistered".into() }),
    }
}

pub(crate) async fn cleanup_staging_async(root: Arc<ConfinedReceiveRoot>, tid_hex: String) {
    let _ = tokio::task::spawn_blocking(move || root.cleanup_transfer_staging(&tid_hex)).await;
}

pub(crate) async fn handle_terminal_or_bad_recv_msg(
    fsm: &mut ReceiverTransferFsm,
    msg: &TransferMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", timeout).await;
        return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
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
            send_protocol_error(send, Some(tid), ErrorCode::InvalidStateTransition, "unexpected receiver control frame", timeout).await;
            TransferState::Failed { reason: format!("ProtocolViolation: unexpected frame in {phase}") }
        }
    }
}
