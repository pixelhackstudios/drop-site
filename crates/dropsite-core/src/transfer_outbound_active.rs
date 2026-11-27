use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, SenderTransferFsm, TransferCancel, TransferCancelReason,
    TransferId, TransferMessage,
};
use dropsite_transfers::{
    PinnedSourceFile, check_space_budget, expected_outboard_bytes, same_filesystem,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_inbound_active::send_protocol_error;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::{read_cbor_frame_with_timeout, write_cbor_frame_with_timeout};

/// Prepare pre-offer pinned source handle and preflight outboard budget BEFORE dialing.
/// Called inside `tokio::task::spawn_blocking` so filesystem I/O never blocks async workers.
pub(crate) fn pin_source_for_send(
    shared: &Arc<RuntimeShared>,
    source_path: &Path,
) -> Result<(PinnedSourceFile, u64), CoreError> {
    let open_permit = shared.budgets.try_acquire_open_file()?;
    let pinned = PinnedSourceFile::open(source_path, open_permit)?;
    let outboard_bytes = expected_outboard_bytes(pinned.total_bytes());
    if outboard_bytes > 0 {
        let temp_dir = std::env::temp_dir();
        let avail = shared.free_space.available_bytes(&temp_dir)?;
        let share_fs = shared
            .config
            .receive_dir
            .as_deref()
            .is_some_and(|r| same_filesystem(&temp_dir, r));
        let bsnap = shared.budgets.snapshot();
        let reserved = if share_fs {
            bsnap.reserved_outboard_bytes.saturating_add(bsnap.reserved_staging_bytes)
        } else {
            bsnap.reserved_outboard_bytes
        };
        let floor = shared.budgets.config().min_free_space_bytes;
        check_space_budget(avail, outboard_bytes, reserved, floor)?;
    }
    Ok((pinned, outboard_bytes))
}

pub(crate) fn allocate_local_transfer_id(shared: &Arc<RuntimeShared>) -> u64 {
    shared.next_transfer_local_id.fetch_add(1, Ordering::Relaxed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_post_accept_sender(
    shared: &Arc<RuntimeShared>,
    fsm: &mut SenderTransferFsm,
    view: &mut TransferView,
    transfer_id: TransferId,
    outboard_bytes: u64,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let peer_id = view.peer_device_id;

    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        send_cancel(send, transfer_id, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled { reason: "ResourceLimit".into() };
    };

    // P1-02: Atomically enforce free-space floor + shared-FS staging/outboard reservation.
    let _outboard_permit = if outboard_bytes > 0 {
        let fs = shared.free_space.clone();
        let recv_dir = shared.config.receive_dir.clone();
        let Ok(Ok((avail, share_fs))) = tokio::task::spawn_blocking(move || {
            let temp_dir = std::env::temp_dir();
            let avail = fs.available_bytes(&temp_dir)?;
            let shared_fs = recv_dir.as_deref().is_some_and(|r| same_filesystem(&temp_dir, r));
            Ok::<(u64, bool), dropsite_transfers::TransferError>((avail, shared_fs))
        })
        .await
        else {
            send_cancel(send, transfer_id, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Cancelled { reason: "OutboardSpaceQueryFailed".into() };
        };
        match shared.budgets.try_reserve_outboard_with_space(outboard_bytes, avail, share_fs) {
            Ok(p) => Some(p),
            Err(_) => {
                send_cancel(send, transfer_id, TransferCancelReason::StorageError, setup_timeout).await;
                return TransferState::Cancelled { reason: "OutboardSpaceLimit".into() };
            }
        }
    } else {
        None
    };

    // P1-01 & P1-07: Re-verify peer trust & cancellation atomically AFTER async free-space I/O.
    let auth_check = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(view.local_id, || {
            shared.trust.is_trusted(&peer_id).unwrap_or(false)
        })
    };
    match auth_check {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            send_cancel(send, transfer_id, TransferCancelReason::TrustRevoked, setup_timeout).await;
            return TransferState::Cancelled { reason: "TrustRevoked".into() };
        }
        Err(RegisterError::Cancelled(reason)) => {
            send_cancel(send, transfer_id, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        Err(_) => {
            return TransferState::Cancelled { reason: "transfer no longer active".into() };
        }
    }

    view.state = TransferState::Preparing;
    let seq = mutate_snapshot(shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
        seq,
        local_id: view.local_id,
        transfer_id_hex: view.transfer_id_hex.clone(),
        state: TransferState::Preparing,
    });

    // Slice 1 gate: every received frame validated through authoritative `SenderTransferFsm` (P1-04).
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_cancel(send, transfer_id, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        msg = read_cbor_frame_with_timeout::<TransferMessage>(
            recv,
            MAX_CONTROL_FRAME_BYTES,
            shared.config.transfer_idle_timeout,
        ) => {
            match msg {
                Ok(m) => validate_post_accept_peer_msg(fsm, &m, send, transfer_id, setup_timeout).await,
                Err(CoreError::TimedOut(_)) => TransferState::Failed { reason: "transfer idle timeout".into() },
                Err(e) => TransferState::Cancelled { reason: format!("peer closed: {e}") },
            }
        }
    }
}

async fn validate_post_accept_peer_msg(
    fsm: &mut SenderTransferFsm,
    msg: &TransferMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: std::time::Duration,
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
            send_protocol_error(send, Some(tid), ErrorCode::InvalidStateTransition, "unexpected frame in Preparing", timeout).await;
            TransferState::Failed { reason: "ProtocolViolation: unexpected frame in Preparing".into() }
        }
    }
}

pub(crate) async fn send_cancel(
    send: &mut IrohSendStream,
    transfer_id: TransferId,
    reason: TransferCancelReason,
    timeout: std::time::Duration,
) {
    let _ = write_cbor_frame_with_timeout(
        send,
        &TransferMessage::Cancel(TransferCancel { transfer_id, reason }),
        MAX_CONTROL_FRAME_BYTES,
        timeout,
    )
    .await;
    let _ = send.finish();
    let _ = tokio::time::timeout(std::time::Duration::from_millis(250), send.wait_acknowledged()).await;
}
