use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, ReceiverTransferFsm, TransferCancelReason, TransferId,
    TransferMessage,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, DEFAULT_SLAB_BYTES, TransferError, stream_recv_verified,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::transfer_inbound_active::{send_protocol_error, send_transfer_cancel};
use crate::transfer_io::{
    ControlWriteAbort, IrohTransferSource, PROGRESS_COALESCE_INTERVAL, PrepareProgressLimiter,
    ProgressCoalescer, classify_control_read_error, publish_transfer_state,
    write_control_cancellable,
};
use crate::transfer_state::{TransferState, TransferView, WireTransferKey};
use crate::transfer_stream_recv_fin::{
    check_auth_or_cancel, cleanup_staging_async, handle_terminal_or_bad_recv_msg,
    run_receiver_finalize,
};
use crate::wire::read_cbor_frame;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_receiver_streaming(
    shared: &Arc<RuntimeShared>,
    receive_dir: PathBuf,
    wire_key: WireTransferKey,
    fsm: &mut ReceiverTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let idle_timeout = shared.config.transfer_idle_timeout;

    // Phase 1: Await rate-limited PrepareProgress heartbeats and verified TransferReady.
    let mut limiter = PrepareProgressLimiter::new();
    let bao_root = loop {
        let idle = tokio::time::sleep(idle_timeout);
        tokio::pin!(idle);
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                send_transfer_cancel(send, tid, reason, setup_timeout).await;
                return TransferState::Cancelled { reason: format!("{reason:?}") };
            }
            () = &mut idle => {
                send_transfer_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return TransferState::Failed { reason: "transfer idle timeout awaiting Ready".into() };
            }
            remote = read_cbor_frame::<TransferMessage>(recv, MAX_CONTROL_FRAME_BYTES) => {
                let msg = match remote {
                    Ok(m) => m,
                    Err(e) => return classify_control_read_error(e, send, tid, setup_timeout, "Preparing").await,
                };
                if let Err(e) = msg.validate_bounds() {
                    send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", setup_timeout).await;
                    return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                }
                match msg {
                    TransferMessage::PrepareProgress(p) => {
                        if !limiter.try_consume() {
                            send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "PrepareProgress rate limit exceeded", setup_timeout).await;
                            return TransferState::Failed { reason: "ProtocolViolation: PrepareProgress rate limit exceeded".into() };
                        }
                        if let Err(e) = fsm.on_prepare_progress(&p) {
                            send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid PrepareProgress", setup_timeout).await;
                            return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                        }
                        view.bytes_prepared = p.hashed_bytes;
                        mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    }
                    TransferMessage::Ready(r) => match fsm.on_ready(&r) {
                        Ok(()) => break r.bao_root,
                        Err(e) => {
                            send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid TransferReady", setup_timeout).await;
                            return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                        }
                    },
                    other => return handle_terminal_or_bad_recv_msg(fsm, &other, send, tid, setup_timeout, "Preparing").await,
                }
            }
        }
    };

    // Re-check trust & cancel BEFORE creating staging files on disk.
    if let Some(term) = check_auth_or_cancel(shared, view.local_id, view.peer_device_id, send, tid, setup_timeout).await {
        return term;
    }

    // Phase 2: Open pinned receive root, create exclusive staging file, register data rendezvous.
    let Ok(open_permit) = shared.budgets.try_acquire_open_file() else {
        send_transfer_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled { reason: "OpenFileLimit".into() };
    };
    let tid_hex = view.transfer_id_hex.clone();
    let stage_res = tokio::task::spawn_blocking({
        let dir = receive_dir.clone();
        let tid_h = tid_hex.clone();
        move || {
            let root = Arc::new(ConfinedReceiveRoot::open(&dir)?);
            let staged = root.create_staged_transfer(&tid_h, open_permit)?;
            Ok::<_, TransferError>((root, staged))
        }
    })
    .await;
    let (recv_root, mut staged) = match stage_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Failed { reason: format!("staging setup failed: {e}") };
        }
        Err(e) => {
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return TransferState::Failed { reason: format!("staging worker panicked: {e}") };
        }
    };

    let data_rx = shared.transfer_registry.lock().await.register_data_rendezvous(wire_key);
    let Ok(start) = fsm.on_local_start() else {
        drop(staged);
        cleanup_staging_async(recv_root, tid_hex).await;
        return TransferState::Failed { reason: "invalid receiver start transition".into() };
    };
    if let Err(abort) = write_control_cancellable(send, &TransferMessage::Start(start), setup_timeout, cancel_rx).await {
        drop(staged);
        cleanup_staging_async(recv_root, tid_hex).await;
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled { reason: format!("{r:?}") },
            ControlWriteAbort::Error(e) => TransferState::Failed { reason: format!("send TransferStart failed: {e}") },
        };
    }

    view.bao_root_hex = Some(hex::encode(bao_root));
    publish_transfer_state(shared, view, TransferState::Streaming).await;

    // Phase 3: Rendezvous unidirectional Bao data stream and verify every block incrementally.
    let mut data_recv = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            drop(staged);
            cleanup_staging_async(recv_root, tid_hex).await;
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        res = tokio::time::timeout(setup_timeout, data_rx) => match res {
            Ok(Ok(stream)) => stream,
            _ => {
                drop(staged);
                cleanup_staging_async(recv_root, tid_hex).await;
                send_transfer_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return TransferState::Failed { reason: "timed out awaiting data stream".into() };
            }
        },
        remote = read_cbor_frame::<TransferMessage>(recv, MAX_CONTROL_FRAME_BYTES) => {
            drop(staged);
            cleanup_staging_async(recv_root, tid_hex).await;
            return match remote {
                Ok(m) => handle_terminal_or_bad_recv_msg(fsm, &m, send, tid, setup_timeout, "AwaitingData").await,
                Err(e) => classify_control_read_error(e, send, tid, setup_timeout, "AwaitingData").await,
            };
        }
    };

    let Ok(buf_permit) = shared.budgets.try_reserve_buffer_bytes(DEFAULT_SLAB_BYTES) else {
        let _ = data_recv.stop(5);
        drop(staged);
        cleanup_staging_async(recv_root, tid_hex).await;
        send_transfer_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled { reason: "BufferPoolLimit".into() };
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let bytes_received = Arc::new(AtomicU64::new(0));
    let mut coalescer = ProgressCoalescer::new();
    let mut prog_tick = tokio::time::interval(PROGRESS_COALESCE_INTERVAL);
    prog_tick.tick().await;
    let mut last_seen = 0u64;
    let mut last_progress_at = Instant::now();

    let recv_outcome: Result<(), TransferState> = {
        let mut src = IrohTransferSource(&mut data_recv);
        let recv_fut = stream_recv_verified(
            &mut src,
            bao_root,
            view.total_bytes,
            &mut staged.payload_file,
            cancel_flag.clone(),
            bytes_received.clone(),
            buf_permit,
        );
        tokio::pin!(recv_fut);
        // Pin control-stream read OUTSIDE the progress loop so 50ms ticks NEVER drop partial frames!
        let remote_ctrl = read_cbor_frame::<TransferMessage>(recv, MAX_CONTROL_FRAME_BYTES);
        tokio::pin!(remote_ctrl);
        loop {
            tokio::select! {
                biased;
                Ok(()) = cancel_rx.changed() => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    break Err(TransferState::Cancelled { reason: format!("{reason:?}") });
                }
                res = &mut recv_fut => break match res {
                    Ok(()) => Ok(()),
                    Err(TransferError::IntegrityMismatch(m)) if m.contains("truncated/IO") => {
                        if let Ok(Ok(msg)) = tokio::time::timeout(
                            std::time::Duration::from_millis(400),
                            &mut remote_ctrl,
                        )
                        .await
                        {
                            Err(handle_terminal_or_bad_recv_msg(fsm, &msg, send, tid, setup_timeout, "Streaming").await)
                        } else {
                            send_transfer_cancel(send, tid, TransferCancelReason::IntegrityFailed, setup_timeout).await;
                            Err(TransferState::Failed { reason: format!("IntegrityFailed: {m}") })
                        }
                    }
                    Err(TransferError::IntegrityMismatch(m)) => {
                        send_transfer_cancel(send, tid, TransferCancelReason::IntegrityFailed, setup_timeout).await;
                        Err(TransferState::Failed { reason: format!("IntegrityFailed: {m}") })
                    }
                    Err(TransferError::Cancelled) => {
                        let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                        send_transfer_cancel(send, tid, reason, setup_timeout).await;
                        Err(TransferState::Cancelled { reason: format!("{reason:?}") })
                    }
                    Err(e) => {
                        send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                        Err(TransferState::Failed { reason: format!("streaming recv error: {e}") })
                    }
                },
                remote = &mut remote_ctrl => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    break Err(match remote {
                        Ok(m) => handle_terminal_or_bad_recv_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await,
                        Err(e) => classify_control_read_error(e, send, tid, setup_timeout, "Streaming").await,
                    });
                }
                _ = prog_tick.tick() => {
                    let cur = bytes_received.load(Ordering::Relaxed);
                    if cur > last_seen {
                        last_seen = cur;
                        last_progress_at = Instant::now();
                        coalescer.maybe_emit(shared, view, cur).await;
                    } else if last_progress_at.elapsed() >= idle_timeout {
                        cancel_flag.store(true, Ordering::SeqCst);
                        send_transfer_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                        break Err(TransferState::Failed { reason: "streaming idle timeout".into() });
                    }
                }
            }
        }
    };
    if let Err(term_state) = recv_outcome {
        let local_cancel = *cancel_rx.borrow();
        if let Some(reason) = local_cancel {
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
        }
        let _ = data_recv.stop(5);
        drop(staged);
        cleanup_staging_async(recv_root, tid_hex).await;
        return term_state;
    }

    run_receiver_finalize(
        shared,
        recv_root,
        staged,
        bao_root,
        fsm,
        view,
        tid,
        send,
        cancel_rx,
        cancel_flag,
    )
    .await
}
