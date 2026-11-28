use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use dropsite_protocol::{
    FolderMessage, MAX_CONTROL_FRAME_BYTES, ReceiverFolderFsm, TransferCancelReason, TransferId,
};
use dropsite_transfers::{
    BudgetedFolderManifest, ConfinedReceiveRoot, FinalizeOutcome, FolderReceiveResult,
    StagedFolderTransfer, finalize_folder_durable_with_hooks,
};
use dropsite_transport::IrohSendStream;
use tokio::sync::watch;

use crate::engine::RuntimeShared;
use crate::folder_io::{
    FolderControlFrameReader, check_folder_auth_or_cancel, classify_folder_read_error,
    cleanup_staged_folder_async, handle_terminal_or_bad_folder_recv_msg, send_folder_cancel,
};
use crate::transfer_io::{
    PREPARE_HEARTBEAT_INTERVAL, publish_transfer_state, write_control_cancellable,
};
use crate::transfer_state::{TransferState, TransferView};
use crate::transfer_stream_recv_fin::{cleanup_staging_async, record_staging_cleanup_error};
use crate::wire::write_cbor_frame_with_timeout;

/// Phase 4 durable atomic folder publication enforcing pre-commit vs post-commit boundaries
/// (`P1-12`) and keeping `BudgetedFolderManifest` alive strictly past `file_roots` and finalization.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_folder_receiver_finalize(
    shared: &Arc<RuntimeShared>,
    recv_root: Arc<ConfinedReceiveRoot>,
    staged: StagedFolderTransfer,
    manifest: Arc<BudgetedFolderManifest>,
    recv_res: FolderReceiveResult,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    cancel_flag: Arc<AtomicBool>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let staging_key = staged.staging_key.clone();
    let max_dirs_synced = (manifest.dirs().len() as u64).saturating_add(1);
    let tree_root = recv_res.tree_root;

    if fsm.on_tree_verified(tree_root).is_err() {
        drop(recv_res.file_roots);
        drop(manifest);
        cleanup_staged_folder_async(shared, recv_root, staged).await;
        return TransferState::Failed { reason: "invalid folder receiver finalizing transition".into() };
    }
    view.bao_root_hex = Some(hex::encode(tree_root));
    view.bytes_transferred = view.total_bytes;
    publish_transfer_state(shared, view, TransferState::Finalizing).await;

    if let Some(term) = check_folder_auth_or_cancel(shared, view.local_id, view.peer_device_id, send, tid, setup_timeout).await {
        drop(recv_res.file_roots);
        drop(manifest);
        cleanup_staged_folder_async(shared, recv_root, staged).await;
        return term;
    }

    let dirs_synced = Arc::new(AtomicU64::new(0));
    let hooks = shared.config.finalize_fault_hooks;
    // Constraint #1: Keep `manifest` (`BudgetedFolderManifest`) alive strictly until `file_roots`
    // and `finalize_folder_durable_with_hooks` finish, dropping `file_roots` BEFORE `manifest`.
    let mut fin_task = tokio::task::spawn_blocking({
        let rr = recv_root.clone();
        let budgets_fin = shared.budgets.clone();
        let cf = cancel_flag.clone();
        let ds = dirs_synced.clone();
        let file_roots = recv_res.file_roots;
        let files_dur = recv_res.files_durability;
        move || {
            let res = finalize_folder_durable_with_hooks(
                &rr, staged, &manifest, tree_root, &file_roots, files_dur, &budgets_fin, &cf,
                hooks, |n| ds.store(n, Ordering::Relaxed),
            );
            drop(file_roots);
            drop(manifest);
            res
        }
    });

    let mut local_cancelled = false;
    let mut remote_abort: Option<TransferState> = None;
    let mut ctrl_closed = false;
    let mut hb_tick = tokio::time::interval(PREPARE_HEARTBEAT_INTERVAL);
    hb_tick.tick().await;
    let mut last_synced = 0u64;

    let fin_res = loop {
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed(), if !local_cancelled => {
                local_cancelled = true;
                cancel_flag.store(true, Ordering::SeqCst);
            }
            remote = ctrl_rx.next_frame(), if !ctrl_closed && remote_abort.is_none() => match remote {
                Ok(msg) => {
                    let st = handle_terminal_or_bad_folder_recv_msg(fsm, &msg, send, tid, setup_timeout, "Finalizing").await;
                    cancel_flag.store(true, Ordering::SeqCst);
                    remote_abort = Some(st);
                }
                Err(e) => {
                    if matches!(e, crate::CoreError::Protocol(_)) {
                        let st = classify_folder_read_error(e, send, tid, setup_timeout, "Finalizing").await;
                        cancel_flag.store(true, Ordering::SeqCst);
                        remote_abort = Some(st);
                    } else {
                        ctrl_closed = true;
                    }
                }
            },
            _ = hb_tick.tick(), if !local_cancelled && remote_abort.is_none() && !ctrl_closed => {
                let cur = dirs_synced.load(Ordering::Relaxed).min(max_dirs_synced);
                if cur > last_synced && cur <= max_dirs_synced
                    && let Ok(prog) = fsm.on_local_finalize_progress(cur)
                {
                    last_synced = cur;
                    let _ = write_control_cancellable(send, &FolderMessage::FinalizeProgress(prog), setup_timeout, cancel_rx).await;
                }
            }
            res = &mut fin_task => break res,
        }
    };

    match fin_res {
        Ok(Ok(FinalizeOutcome::DurablyCompleted { final_name, durability, cleanup_error })) => {
            if let Some(err) = cleanup_error {
                record_staging_cleanup_error(shared, &staging_key, err).await;
            }
            view.durability = Some(durability);
            if remote_abort.is_none()
                && let Ok(complete) = fsm.on_durably_finalized(durability)
            {
                let _ = write_cbor_frame_with_timeout(
                    send, &FolderMessage::Complete(complete), MAX_CONTROL_FRAME_BYTES, setup_timeout,
                ).await;
                let _ = send.finish();
                let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
            }
            TransferState::Completed { final_name, durability }
        }
        Ok(Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name, reason })) => {
            let _ = send.reset(9);
            TransferState::FinalizedDurabilityUncertain { final_name, reason }
        }
        Ok(Ok(FinalizeOutcome::CancelledBeforeCommit)) => {
            if let Some(st) = remote_abort {
                return st;
            }
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_folder_cancel(send, tid, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        Ok(Err(e)) => {
            cleanup_staging_async(shared, recv_root, staging_key).await;
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            TransferState::Failed { reason: format!("folder finalization failed: {e}") }
        }
        Err(e) => {
            cleanup_staging_async(shared, recv_root, staging_key).await;
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            TransferState::Failed { reason: format!("folder finalization worker panicked: {e}") }
        }
    }
}
