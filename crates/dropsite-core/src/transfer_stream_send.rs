use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, MAX_TRANSFER_DATA_HEADER_BYTES,
    MIN_PREPARE_PROGRESS_STEP_BYTES, PROTOCOL_VERSION_V1, STREAM_KIND_TRANSFER_DATA,
    SenderTransferFsm, TransferCancelReason, TransferDataHeader, TransferId, TransferMessage,
    TransferPrepareProgress,
};
use dropsite_transfers::{
    DEFAULT_SLAB_BYTES, DiskBackedOutboard, OutboardSpacePermit, PinnedSourceFile, TransferError,
    stream_send_verified,
};
use dropsite_transport::{IrohConnection, IrohRecvStream, IrohSendStream};
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::transfer_inbound_active::send_protocol_error;
use crate::transfer_io::{
    ControlWriteAbort, IrohTransferSink, PREPARE_HEARTBEAT_INTERVAL, PROGRESS_COALESCE_INTERVAL,
    ProgressCoalescer, classify_control_read_error, open_uni_with_timeout, publish_transfer_state,
    write_control_cancellable,
};
use crate::transfer_outbound_active::{
    await_sender_complete, handle_unexpected_or_terminal_sender_msg, send_cancel,
};
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::{
    read_cbor_frame, read_cbor_frame_with_timeout, write_cbor_frame_with_timeout,
    write_stream_kind_with_timeout,
};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_sender_streaming(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    source_path: &Path,
    pinned: Arc<PinnedSourceFile>,
    outboard_permit: Option<OutboardSpacePermit>,
    fsm: &mut SenderTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    tracing::debug!(local_id = view.local_id, "sender streaming: acquiring hash worker");
    let Ok(hash_permit) = shared.budgets.try_acquire_hash_worker() else {
        send_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled { reason: "HashWorkerLimit".into() };
    };

    // Phase 1: Disk-backed Bao outboard preparation off async workers with liveness heartbeats.
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let hashed_bytes = Arc::new(AtomicU64::new(0));
    let mut prep_task = tokio::task::spawn_blocking({
        let p = pinned.clone();
        let sp = source_path.to_path_buf();
        let cf = cancel_flag.clone();
        let hb = hashed_bytes.clone();
        move || DiskBackedOutboard::build(&p, &sp, &cf, &hb, outboard_permit, hash_permit)
    });

    let mut hb_tick = tokio::time::interval(PREPARE_HEARTBEAT_INTERVAL);
    hb_tick.tick().await;
    let mut last_hb = 0u64;
    let outboard = {
        let remote_prep = read_cbor_frame::<TransferMessage>(recv, MAX_CONTROL_FRAME_BYTES);
        tokio::pin!(remote_prep);
        loop {
            tokio::select! {
                biased;
                Ok(()) = cancel_rx.changed() => {
                    tracing::debug!(local_id = view.local_id, "sender prep: cancel_rx fired");
                    cancel_flag.store(true, Ordering::SeqCst);
                    let _ = prep_task.await;
                    let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    tracing::debug!(local_id = view.local_id, "sender prep: prep_task joined, sending cancel");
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
                remote = &mut remote_prep => {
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
        }
    };

    let Ok(ready) = fsm.on_local_ready(outboard.root()) else {
        return TransferState::Failed { reason: "invalid sender ready transition".into() };
    };
    view.bao_root_hex = Some(hex::encode(outboard.root()));
    view.bytes_prepared = view.total_bytes;
    mutate_snapshot(shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;

    if let Err(abort) = write_control_cancellable(send, &TransferMessage::Ready(ready), setup_timeout, cancel_rx).await {
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled { reason: format!("{r:?}") },
            ControlWriteAbort::Error(e) => TransferState::Failed { reason: format!("send TransferReady failed: {e}") },
        };
    }

    // Phase 2: Await TransferStart from receiver.
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        res = read_cbor_frame_with_timeout::<TransferMessage>(recv, MAX_CONTROL_FRAME_BYTES, shared.config.transfer_idle_timeout) => {
            match res {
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
    }

    // Re-verify trust & cancellation atomically right before opening the payload stream.
    let peer_id = view.peer_device_id;
    let auth = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(view.local_id, || shared.trust.is_trusted(&peer_id).unwrap_or(false))
    };
    match auth {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            send_cancel(send, tid, TransferCancelReason::TrustRevoked, setup_timeout).await;
            return TransferState::Cancelled { reason: "TrustRevoked".into() };
        }
        Err(RegisterError::Cancelled(r)) => {
            send_cancel(send, tid, r, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{r:?}") };
        }
        Err(_) => return TransferState::Cancelled { reason: "transfer unregistered".into() },
    }

    // Phase 3: Open unidirectional Bao data stream and stream verified blocks.
    let Ok(buf_permit) = shared.budgets.try_reserve_buffer_bytes(DEFAULT_SLAB_BYTES) else {
        send_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
        return TransferState::Cancelled { reason: "BufferPoolLimit".into() };
    };
    let mut data_send = match open_uni_with_timeout(conn, setup_timeout).await {
        Ok(s) => s,
        Err(e) => return TransferState::Failed { reason: format!("open data stream failed: {e}") },
    };
    let hdr = TransferDataHeader { version: PROTOCOL_VERSION_V1, transfer_id: tid };
    if write_stream_kind_with_timeout(&mut data_send, STREAM_KIND_TRANSFER_DATA, setup_timeout).await.is_err()
        || write_cbor_frame_with_timeout(&mut data_send, &hdr, MAX_TRANSFER_DATA_HEADER_BYTES, setup_timeout).await.is_err()
    {
        let _ = data_send.reset(5);
        return TransferState::Failed { reason: "write data stream header failed".into() };
    }

    publish_transfer_state(shared, view, TransferState::Streaming).await;
    tracing::debug!(local_id = view.local_id, "sender streaming: entered payload stream loop");
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let mut coalescer = ProgressCoalescer::new();
    let mut prog_tick = tokio::time::interval(PROGRESS_COALESCE_INTERVAL);
    prog_tick.tick().await;

    let stream_outcome: Result<(), TransferState> = {
        let mut sink = IrohTransferSink(&mut data_send);
        let send_fut = stream_send_verified(
            &pinned,
            source_path,
            outboard,
            &mut sink,
            cancel_flag.clone(),
            bytes_sent.clone(),
            buf_permit,
        );
        tokio::pin!(send_fut);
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
                        // A peer's QUIC STOP_SENDING on the data stream can race its TransferCancel
                        // on the control stream; await the ALREADY-PINNED control read briefly!
                        if let Ok(Ok(m)) = tokio::time::timeout(
                            std::time::Duration::from_millis(400),
                            &mut remote_ctrl,
                        )
                        .await
                        {
                            Err(handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await)
                        } else {
                            send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                            Err(TransferState::Failed { reason: format!("streaming send error: {e}") })
                        }
                    }
                },
                remote = &mut remote_ctrl => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    break Err(match remote {
                        Ok(m) => handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "Streaming").await,
                        Err(e) => classify_control_read_error(e, send, tid, setup_timeout, "Streaming").await,
                    });
                }
                _ = prog_tick.tick() => {
                    coalescer.maybe_emit(shared, view, bytes_sent.load(Ordering::Relaxed)).await;
                }
            }
        }
    };
    if let Err(term_state) = stream_outcome {
        tracing::debug!(local_id = view.local_id, "sender streaming: exiting stream_outcome with err");
        let _ = data_send.reset(5);
        let local_cancel = *cancel_rx.borrow();
        if let Some(reason) = local_cancel {
            send_cancel(send, tid, reason, setup_timeout).await;
        }
        return term_state;
    }

    await_sender_complete(shared, fsm, view, tid, send, recv, cancel_rx).await
}
