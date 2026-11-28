use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dropsite_protocol::file_resume_wire::{
    FILE_RESUME_VERSION, FileResumeFrame, FileResumeMessage,
};
use dropsite_protocol::{
    ErrorCode, MAX_TRANSFER_DATA_HEADER_BYTES, MIN_PREPARE_PROGRESS_STEP_BYTES,
    PROTOCOL_VERSION_V1, STREAM_KIND_TRANSFER_DATA, SenderTransferFsm, TransferCancelReason,
    TransferDataHeader, TransferId, TransferMessage, TransferPrepareProgress,
};
use dropsite_transfers::{
    BlockingIoTracker, DiskBackedOutboard, OutboardSpacePermit, PinnedSourceFile,
    SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES, TransferError,
    stream_send_verified_with_hooks,
};
use dropsite_transport::{IrohConnection, IrohSendStream};
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::transfer_inbound_active::send_protocol_error;
use crate::transfer_io::{
    ControlFrameReader, ControlWriteAbort, IrohTransferSink, PREPARE_HEARTBEAT_INTERVAL,
    PROGRESS_COALESCE_INTERVAL, ProgressCoalescer, classify_control_read_error,
    open_uni_with_timeout, publish_transfer_state, write_control_cancellable,
};
use crate::transfer_outbound_active::{
    await_sender_complete, handle_unexpected_or_terminal_sender_msg, send_cancel,
};
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::{write_cbor_frame_with_timeout, write_stream_kind_with_timeout};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_sender_streaming(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    resume_enabled: bool,
    source_path: &Path,
    pinned: Arc<PinnedSourceFile>,
    outboard_space_permit: Option<OutboardSpacePermit>,
    fsm: &mut SenderTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let idle_timeout = shared.config.transfer_idle_timeout;

    // P1-13: Account for ALL preparation allocations & handles (512 KiB buffers + 2 FDs + hash worker).
    let (Ok(hash_permit), Ok(prep_buf_permit), Ok(ob_file_permit), Ok(prep_src_permit)) = (
        shared.budgets.try_acquire_hash_worker(),
        shared
            .budgets
            .try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES),
        shared.budgets.try_acquire_open_file(),
        shared.budgets.try_acquire_open_file(),
    ) else {
        send_cancel(
            send,
            tid,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "PrepResourceLimit".into(),
        };
    };

    // Phase 1: Disk-backed Bao outboard preparation off async workers with liveness heartbeats.
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let hashed_bytes = Arc::new(AtomicU64::new(0));
    let mut prep_task = tokio::task::spawn_blocking({
        let p = pinned.clone();
        let sp = source_path.to_path_buf();
        let cf = cancel_flag.clone();
        let hb = hashed_bytes.clone();
        move || {
            DiskBackedOutboard::build(
                &p,
                &sp,
                &cf,
                &hb,
                outboard_space_permit,
                ob_file_permit,
                prep_src_permit,
                prep_buf_permit,
                hash_permit,
            )
        }
    });

    let mut hb_tick = tokio::time::interval(PREPARE_HEARTBEAT_INTERVAL);
    hb_tick.tick().await;
    let mut last_hb = 0u64;
    let outboard = loop {
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                cancel_flag.store(true, Ordering::SeqCst);
                let _ = prep_task.await;
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                send_cancel(send, tid, reason, setup_timeout).await;
                return TransferState::Cancelled { reason: format!("{reason:?}") };
            }
            res = &mut prep_task => match res {
                Ok(Ok(ob)) => break ob,
                Ok(Err(TransferError::SourceMutated(m))) => {
                    send_cancel(send, tid, TransferCancelReason::SourceMutated, setup_timeout).await;
                    return TransferState::Cancelled { reason: format!("SourceMutated: {m}") };
                }
                Ok(Err(TransferError::Cancelled)) => {
                    let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    send_cancel(send, tid, reason, setup_timeout).await;
                    return TransferState::Cancelled { reason: format!("{reason:?}") };
                }
                Ok(Err(e)) => {
                    send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                    return TransferState::Failed { reason: format!("outboard build failed: {e}") };
                }
                Err(e) => {
                    send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                    return TransferState::Failed { reason: format!("outboard worker panicked: {e}") };
                }
            },
            remote = ctrl_rx.next_frame() => {
                cancel_flag.store(true, Ordering::SeqCst);
                let _ = prep_task.await;
                return match remote {
                    Ok(m) => handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "Preparing").await,
                    Err(e) => classify_control_read_error(e, send, tid, setup_timeout, "Preparing").await,
                };
            }
            _ = hb_tick.tick() => {
                let cur = hashed_bytes.load(Ordering::Relaxed).min(view.total_bytes);
                if cur > last_hb && cur < view.total_bytes && (cur - last_hb) >= MIN_PREPARE_PROGRESS_STEP_BYTES {
                    last_hb = cur;
                    view.bytes_prepared = cur;
                    mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    let hb_msg = TransferMessage::PrepareProgress(TransferPrepareProgress { transfer_id: tid, hashed_bytes: cur });
                    if let Err(abort) = write_control_cancellable(send, &hb_msg, setup_timeout, cancel_rx).await {
                        cancel_flag.store(true, Ordering::SeqCst);
                        let _ = prep_task.await;
                        return match abort {
                            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled { reason: format!("{r:?}") },
                            ControlWriteAbort::Error(e) => TransferState::Failed { reason: format!("heartbeat send failed: {e}") },
                        };
                    }
                }
            }
        }
    };

    let resume_commitment = if resume_enabled {
        match crate::resume_initial_send::persist_commitment(
            shared,
            source_path,
            view,
            outboard.root(),
            tid,
            send,
        )
        .await
        {
            Ok(commitment) => Some(commitment),
            Err(state) => return state,
        }
    } else {
        None
    };

    let Ok(ready) = fsm.on_local_ready(outboard.root()) else {
        return TransferState::Failed {
            reason: "invalid sender ready transition".into(),
        };
    };
    view.bao_root_hex = Some(hex::encode(outboard.root()));
    view.bytes_prepared = view.total_bytes;
    mutate_snapshot(shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;

    if let Err(abort) = write_control_cancellable(
        send,
        &TransferMessage::Ready(ready),
        setup_timeout,
        cancel_rx,
    )
    .await
    {
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                reason: format!("{r:?}"),
            },
            ControlWriteAbort::Error(e) => TransferState::Failed {
                reason: format!("send TransferReady failed: {e}"),
            },
        };
    }

    if let Some(commitment) = &resume_commitment {
        let commit = TransferMessage::Resume(FileResumeFrame {
            version: FILE_RESUME_VERSION,
            message: FileResumeMessage::Commit(commitment.clone()),
        });
        if let Err(abort) = write_control_cancellable(send, &commit, setup_timeout, cancel_rx).await
        {
            return match abort {
                ControlWriteAbort::Cancelled(reason) => TransferState::Cancelled {
                    reason: format!("{reason:?}"),
                },
                ControlWriteAbort::Error(error) => TransferState::Failed {
                    reason: format!("send resume commitment failed: {error}"),
                },
            };
        }
        match ctrl_rx.next_frame_with_timeout(idle_timeout).await {
            Ok(TransferMessage::Resume(FileResumeFrame {
                version: FILE_RESUME_VERSION,
                message: FileResumeMessage::Committed { id },
            })) if id == commitment.id => {}
            Ok(other) => {
                return handle_unexpected_or_terminal_sender_msg(
                    fsm,
                    &other,
                    send,
                    tid,
                    setup_timeout,
                    "AwaitingResumeCommitted",
                )
                .await;
            }
            Err(error) => {
                return classify_control_read_error(
                    error,
                    send,
                    tid,
                    setup_timeout,
                    "AwaitingResumeCommitted",
                )
                .await;
            }
        }
    }

    // Phase 2: Await TransferStart from receiver using preserved ControlFrameReader.
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        res = ctrl_rx.next_frame_with_timeout(idle_timeout) => match res {
            Ok(TransferMessage::Start(s)) => {
                if let Err(e) = fsm.on_start(&s) {
                    send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid TransferStart", setup_timeout).await;
                    return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                }
            }
            Ok(m) => return handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "AwaitingStart").await,
            Err(e) => return classify_control_read_error(e, send, tid, setup_timeout, "AwaitingStart").await,
        }
    }

    let peer_id = view.peer_device_id;
    let auth = shared
        .check_transfer_authorized(view.local_id, peer_id)
        .await;
    match auth {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            send_cancel(send, tid, TransferCancelReason::TrustRevoked, setup_timeout).await;
            return TransferState::Cancelled {
                reason: "TrustRevoked".into(),
            };
        }
        Err(RegisterError::Cancelled(r)) => {
            send_cancel(send, tid, r, setup_timeout).await;
            return TransferState::Cancelled {
                reason: format!("{r:?}"),
            };
        }
        Err(_) => {
            return TransferState::Cancelled {
                reason: "transfer unregistered".into(),
            };
        }
    }

    // Phase 3: Open uni Bao stream with exact P1-13 permits (576 KiB buffers + cloned source FD).
    let (Ok(buf_permit), Ok(src_clone_permit)) = (
        shared
            .budgets
            .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES),
        shared.budgets.try_acquire_open_file(),
    ) else {
        send_cancel(
            send,
            tid,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "StreamResourceLimit".into(),
        };
    };
    let mut data_send = match open_uni_with_timeout(conn, setup_timeout).await {
        Ok(s) => s,
        Err(e) => {
            return TransferState::Failed {
                reason: format!("open data stream failed: {e}"),
            };
        }
    };
    let hdr = TransferDataHeader {
        version: PROTOCOL_VERSION_V1,
        transfer_id: tid,
    };
    if write_stream_kind_with_timeout(&mut data_send, STREAM_KIND_TRANSFER_DATA, setup_timeout)
        .await
        .is_err()
        || write_cbor_frame_with_timeout(
            &mut data_send,
            &hdr,
            MAX_TRANSFER_DATA_HEADER_BYTES,
            setup_timeout,
        )
        .await
        .is_err()
    {
        let _ = data_send.reset(5);
        return TransferState::Failed {
            reason: "write data stream header failed".into(),
        };
    }

    publish_transfer_state(shared, view, TransferState::Streaming).await;
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let mut coalescer = ProgressCoalescer::new();
    let mut prog_tick = tokio::time::interval(PROGRESS_COALESCE_INTERVAL);
    prog_tick.tick().await;
    let mut last_sent = 0u64;
    let mut last_progress_at = Instant::now();

    let io_tracker = BlockingIoTracker::new();
    let mut peer_terminated = false;
    let stream_outcome: Result<(), TransferState> = {
        let mut sink = IrohTransferSink(&mut data_send);
        let send_fut = stream_send_verified_with_hooks(
            &pinned,
            source_path,
            outboard,
            &mut sink,
            cancel_flag.clone(),
            bytes_sent.clone(),
            src_clone_permit,
            buf_permit,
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
                    Ok(()) => Ok(()),
                    Err(TransferError::SourceMutated(m)) => {
                        send_cancel(send, tid, TransferCancelReason::SourceMutated, setup_timeout).await;
                        Err(TransferState::Cancelled { reason: format!("SourceMutated: {m}") })
                    }
                    Err(TransferError::Cancelled) => {
                        let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                        send_cancel(send, tid, reason, setup_timeout).await;
                        Err(TransferState::Cancelled { reason: format!("{reason:?}") })
                    }
                    Err(e) => {
                        if let Ok(m) = ctrl_rx.next_frame_with_timeout(Duration::from_millis(400)).await {
                            Err(handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await)
                        } else {
                            send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                            Err(TransferState::Failed { reason: format!("streaming send error: {e}") })
                        }
                    }
                },
                remote = ctrl_rx.next_frame() => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    peer_terminated |= remote.is_ok();
                    break Err(match remote {
                        Ok(m) => handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await,
                        Err(e) => classify_control_read_error(e, send, tid, setup_timeout, "Streaming").await,
                    });
                }
                _ = prog_tick.tick() => {
                    let cur = bytes_sent.load(Ordering::Relaxed);
                    if cur > last_sent {
                        last_sent = cur;
                        last_progress_at = Instant::now();
                        coalescer.maybe_emit(shared, view, cur).await;
                    } else if last_progress_at.elapsed() >= idle_timeout {
                        cancel_flag.store(true, Ordering::SeqCst);
                        send_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                        break Err(TransferState::Failed { reason: "sender streaming idle timeout".into() });
                    }
                }
            }
        }
    };
    if let Err(term_state) = stream_outcome {
        let _ = data_send.reset(5);
        let local_cancel = *cancel_rx.borrow();
        if let Some(reason) = local_cancel {
            send_cancel(send, tid, reason, setup_timeout).await;
        }
        // P1-15: Join any in-flight blocking slab read before reporting terminal cleanup complete.
        io_tracker.wait_idle().await;
        // A transport loss is an interruption and keeps the record. A local
        // cancel, trust revocation, or a terminal frame from the peer (whose
        // stage is gone) ends eligibility.
        if local_cancel.is_some() || peer_terminated {
            crate::resume_attempt::remove_terminal_sender_record(
                shared,
                resume_commitment.as_ref(),
                &term_state,
            )
            .await;
        }
        return term_state;
    }

    let state = await_sender_complete(shared, fsm, view, tid, send, ctrl_rx, cancel_rx).await;
    crate::resume_attempt::remove_terminal_sender_record(
        shared,
        resume_commitment.as_ref(),
        &state,
    )
    .await;
    state
}
