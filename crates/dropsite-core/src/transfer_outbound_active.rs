use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::{
    MAX_CONTROL_FRAME_BYTES, TransferCancel, TransferCancelReason, TransferId, TransferMessage,
};
use dropsite_transfers::{PinnedSourceFile, check_space_budget, expected_outboard_bytes};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::{read_cbor_frame_with_timeout, write_cbor_frame_with_timeout};

/// Prepare pre-offer pinned source handle and validate outboard budget BEFORE dialing.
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
        let reserved = shared.budgets.snapshot().reserved_outboard_bytes;
        let floor = shared.budgets.config().min_free_space_bytes;
        check_space_budget(avail, outboard_bytes, reserved, floor)?;
    }
    Ok((pinned, outboard_bytes))
}

pub(crate) fn allocate_local_transfer_id(shared: &Arc<RuntimeShared>) -> u64 {
    shared.next_transfer_local_id.fetch_add(1, Ordering::Relaxed)
}

pub(crate) async fn run_post_accept_sender(
    shared: &Arc<RuntimeShared>,
    view: &mut TransferView,
    transfer_id: TransferId,
    outboard_bytes: u64,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        send_cancel(send, transfer_id, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled {
            reason: "ResourceLimit".into(),
        };
    };
    let Ok(_outboard_permit) = shared.budgets.try_reserve_outboard_bytes(outboard_bytes) else {
        send_cancel(send, transfer_id, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled {
            reason: "OutboardSpaceLimit".into(),
        };
    };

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

    // Slice 1 gate: wait cleanly for cancel/revoke/idle timeout. Slice 2 plugs DiskBackedOutboard
    // + Ready -> Start -> Bao streaming -> TransferComplete here.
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
                Ok(TransferMessage::Cancel(c)) => TransferState::Cancelled { reason: format!("{:?}", c.reason) },
                Ok(TransferMessage::Error(e)) => TransferState::Failed { reason: format!("{:?}: {}", e.code, e.detail) },
                Ok(_) => TransferState::Failed { reason: "streaming deferred to M1.2 Slice 2".into() },
                Err(CoreError::TimedOut(_)) => TransferState::Failed { reason: "transfer idle timeout".into() },
                Err(e) => TransferState::Cancelled { reason: format!("peer closed: {e}") },
            }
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
