use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dropsite_protocol::{
    FolderAuditProgress, FolderMessage, FolderPrepareProgress, MIN_PREPARE_PROGRESS_STEP_BYTES,
    STREAM_KIND_FOLDER_DATA, SenderFolderFsm, TransferCancelReason, TransferId,
};
use dropsite_transfers::{
    BlockingIoTracker, FolderSendProgress, SENDER_STREAM_BUFFER_BYTES, ScannedFolderPlan,
    TransferError, stream_send_folder_verified,
};
use dropsite_transport::{IrohConnection, IrohSendStream};
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    FolderControlFrameReader, classify_folder_read_error, handle_terminal_or_bad_folder_sender_msg,
    send_folder_cancel,
};
use crate::folder_outbound_active::await_folder_sender_complete;
use crate::transfer_io::{
    ControlWriteAbort, IrohTransferSink, PREPARE_HEARTBEAT_INTERVAL, PROGRESS_COALESCE_INTERVAL,
    ProgressCoalescer, open_uni_with_timeout, publish_transfer_state, write_control_cancellable,
};
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::write_stream_kind_with_timeout;

/// Open `STREAM_KIND_FOLDER_DATA` (`0x07`), stream verified files via `stream_send_folder_verified`
/// with torn-read-free `FolderPrepareProgress` + `FolderAuditProgress` liveness heartbeats and
/// coalesced progress, join all blocking workers on cancel/error (`P1-15`), then await `FolderComplete`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_folder_sender_streaming(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    plan: Arc<ScannedFolderPlan>,
    fsm: &mut SenderFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let idle_timeout = shared.config.transfer_idle_timeout;
    let dir_count = plan.dirs().len() as u64;
    let total_entries = (plan.files().len() as u64).saturating_add(dir_count);

    let Ok(buf_permit) = shared.budgets.try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES) else {
        send_folder_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled { reason: "StreamResourceLimit".into() };
    };
    let mut data_send = match open_uni_with_timeout(conn, setup_timeout).await {
        Ok(s) => s,
        Err(e) => return TransferState::Failed { reason: format!("open folder data stream failed: {e}") },
    };
    if let Err(e) = write_stream_kind_with_timeout(&mut data_send, STREAM_KIND_FOLDER_DATA, setup_timeout).await {
        let _ = data_send.reset(5);
        return TransferState::Failed { reason: format!("write folder stream kind failed: {e}") };
    }

    publish_transfer_state(shared, view, TransferState::Streaming).await;

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let progress = FolderSendProgress::default();
    let payload_sent = progress.payload_bytes_sent.clone();
    let prep_idx = progress.prep_entry_index.clone();
    let prep_hashed = progress.prep_file_hashed_bytes.clone();
    let audited_cnt = progress.entries_audited.clone();

    let mut coalescer = ProgressCoalescer::new();
    let mut prog_tick = tokio::time::interval(PROGRESS_COALESCE_INTERVAL);
    prog_tick.tick().await;
    let mut hb_tick = tokio::time::interval(PREPARE_HEARTBEAT_INTERVAL);
    hb_tick.tick().await;

    let mut last_sent = 0u64;
    let mut last_prep_tick = (0u64, 0u64);
    let mut last_activity_at = Instant::now();
    // Torn-read guard across independent `(prep_entry_index, prep_file_hashed_bytes)` atomics:
    // only emit `FolderPrepareProgress` after observing strictly advancing bytes on the same index.
    let mut observed_prep: Option<(u64, u64)> = None;
    let mut last_sent_prep: Option<(u64, u64)> = None;
    let mut last_sent_audited = 0u64;
    let mut audit_started = false;

    let io_tracker = BlockingIoTracker::new();
    let stream_outcome: Result<[u8; 32], TransferState> = {
        let mut sink = IrohTransferSink(&mut data_send);
        let send_fut = stream_send_folder_verified(
            plan.clone(),
            tid,
            &mut sink,
            shared.budgets.clone(),
            shared.free_space.clone(),
            shared.config.receive_dir.clone(),
            buf_permit,
            cancel_flag.clone(),
            progress,
            io_tracker.clone(),
            shared.config.stream_io_fault_hooks,
        );
        tokio::pin!(send_fut);
        loop {
            tokio::select! {
                biased;
                Ok(()) = cancel_rx.changed() => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    break Err(TransferState::Cancelled { reason: format!("{reason:?}") });
                }
                res = &mut send_fut => break match res {
                    Ok(tree_root) => Ok(tree_root),
                    Err(TransferError::SourceMutated(m)) => {
                        send_folder_cancel(send, tid, TransferCancelReason::SourceMutated, setup_timeout).await;
                        Err(TransferState::Cancelled { reason: format!("SourceMutated: {m}") })
                    }
                    Err(TransferError::Cancelled) => {
                        let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                        send_folder_cancel(send, tid, reason, setup_timeout).await;
                        Err(TransferState::Cancelled { reason: format!("{reason:?}") })
                    }
                    Err(e) => {
                        if let Ok(m) = ctrl_rx.next_frame_with_timeout(Duration::from_millis(400)).await {
                            Err(handle_terminal_or_bad_folder_sender_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await)
                        } else {
                            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                            Err(TransferState::Failed { reason: format!("folder streaming send error: {e}") })
                        }
                    }
                },
                remote = ctrl_rx.next_frame() => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    break Err(match remote {
                        Ok(m) => handle_terminal_or_bad_folder_sender_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await,
                        Err(e) => classify_folder_read_error(e, send, tid, setup_timeout, "Streaming").await,
                    });
                }
                _ = prog_tick.tick() => {
                    let cur = payload_sent.load(Ordering::Relaxed);
                    let cur_prep = (prep_idx.load(Ordering::Relaxed), prep_hashed.load(Ordering::Relaxed));
                    if cur > last_sent {
                        last_sent = cur;
                        last_activity_at = Instant::now();
                        coalescer.maybe_emit(shared, view, cur).await;
                    } else if cur_prep != last_prep_tick || audited_cnt.load(Ordering::Relaxed) > last_sent_audited {
                        last_prep_tick = cur_prep;
                        last_activity_at = Instant::now();
                    } else if last_activity_at.elapsed() >= idle_timeout {
                        cancel_flag.store(true, Ordering::SeqCst);
                        send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                        break Err(TransferState::Failed { reason: "sender folder streaming idle timeout".into() });
                    }
                }
                _ = hb_tick.tick() => {
                    let cur_audited = audited_cnt.load(Ordering::Relaxed).min(total_entries);
                    if cur_audited > last_sent_audited {
                        audit_started = true;
                        last_sent_audited = cur_audited;
                        last_activity_at = Instant::now();
                        let msg = FolderMessage::AuditProgress(FolderAuditProgress {
                            transfer_id: tid,
                            entries_audited: cur_audited,
                        });
                        if let Err(abort) = write_control_cancellable(send, &msg, setup_timeout, cancel_rx).await {
                            cancel_flag.store(true, Ordering::SeqCst);
                            break Err(map_write_abort(abort, "AuditProgress"));
                        }
                    } else if !audit_started {
                        let idx1 = prep_idx.load(Ordering::Relaxed);
                        let hashed = prep_hashed.load(Ordering::Relaxed);
                        let idx2 = prep_idx.load(Ordering::Relaxed);
                        if idx1 == idx2
                            && let Some(entry) = plan.files().get(idx1 as usize)
                        {
                            let clamped = hashed.min(entry.size);
                            if let Some((prev_obs_idx, prev_obs_b)) = observed_prep
                                && prev_obs_idx == idx1
                                && clamped > prev_obs_b
                            {
                                let can_send = match last_sent_prep {
                                    Some((li, _)) if idx1 < li => false,
                                    Some((li, lb)) if idx1 == li => {
                                        clamped > lb
                                            && ((clamped - lb) >= MIN_PREPARE_PROGRESS_STEP_BYTES
                                                || clamped == entry.size)
                                    }
                                    _ => clamped >= MIN_PREPARE_PROGRESS_STEP_BYTES || clamped == entry.size,
                                };
                                if can_send {
                                    last_sent_prep = Some((idx1, clamped));
                                    last_activity_at = Instant::now();
                                    view.bytes_prepared = clamped;
                                    mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                                    let msg = FolderMessage::PrepareProgress(FolderPrepareProgress {
                                        transfer_id: tid,
                                        entry_index: idx1,
                                        file_hashed_bytes: clamped,
                                    });
                                    if let Err(abort) = write_control_cancellable(send, &msg, setup_timeout, cancel_rx).await {
                                        cancel_flag.store(true, Ordering::SeqCst);
                                        break Err(map_write_abort(abort, "PrepareProgress"));
                                    }
                                }
                            }
                            observed_prep = Some((idx1, clamped));
                        }
                    }
                }
            }
        }
    };

    let tree_root = match stream_outcome {
        Ok(root) => root,
        Err(term_state) => {
            let _ = data_send.reset(5);
            let local_cancel = *cancel_rx.borrow();
            if let Some(reason) = local_cancel {
                send_folder_cancel(send, tid, reason, setup_timeout).await;
            }
            // `P1-15`: Wait for any in-flight blocking read/prep/audit worker BEFORE reporting terminal!
            io_tracker.wait_idle().await;
            return term_state;
        }
    };

    io_tracker.wait_idle().await;
    await_folder_sender_complete(shared, dir_count, tree_root, fsm, view, tid, send, ctrl_rx, cancel_rx).await
}

fn map_write_abort(abort: ControlWriteAbort, label: &str) -> TransferState {
    match abort {
        ControlWriteAbort::Cancelled(r) => TransferState::Cancelled { reason: format!("{r:?}") },
        ControlWriteAbort::Error(e) => TransferState::Failed {
            reason: format!("send Folder{label} failed: {e}"),
        },
    }
}
