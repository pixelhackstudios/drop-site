use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dropsite_protocol::{
    ErrorCode, ReceiverTransferFsm, TransferCancelReason, TransferId, TransferMessage,
};
use dropsite_transfers::{
    BlockingIoTracker, RECEIVER_STREAM_BUFFER_BYTES, TransferError, stream_recv_resume_verified,
    stream_recv_verified_with_hooks,
};
use dropsite_transport::IrohSendStream;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::transfer_inbound_active::{send_protocol_error, send_transfer_cancel};
use crate::transfer_io::{
    ControlFrameReader, ControlWriteAbort, IrohTransferSource, PROGRESS_COALESCE_INTERVAL,
    PrepareProgressLimiter, ProgressCoalescer, classify_control_read_error, publish_transfer_state,
    write_control_cancellable,
};
use crate::transfer_registry::IncomingDataStream;
use crate::transfer_state::{TransferKind, TransferState, TransferView, WireTransferKey};
use crate::transfer_stream_recv_fin::{
    check_auth_or_cancel, cleanup_handle_async, cleanup_staged_async,
    handle_terminal_or_bad_recv_msg, run_receiver_finalize,
};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_receiver_streaming(
    shared: &Arc<RuntimeShared>,
    negotiated_version: u16,
    resume_enabled: bool,
    staging_permit: dropsite_transfers::StagingSpacePermit,
    wire_key: WireTransferKey,
    fsm: &mut ReceiverTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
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
            remote = ctrl_rx.next_frame() => {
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

    if let Some(term) = check_auth_or_cancel(
        shared,
        view.local_id,
        view.peer_device_id,
        send,
        tid,
        setup_timeout,
    )
    .await
    {
        return term;
    }

    // Phase 2: Receiver-owned random staging key (independent of sender wire TransferId!).
    // Account for BOTH persistent staging handles (`payload.part` + `staging.lock`, P1-17).
    let (Ok(payload_permit), Ok(lock_permit)) = (
        shared.budgets.try_acquire_open_file(),
        shared.budgets.try_acquire_open_file(),
    ) else {
        send_transfer_cancel(
            send,
            tid,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "OpenFileLimit".into(),
        };
    };
    let mut key_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut key_bytes);
    let staging_key = hex::encode(key_bytes);

    let recv_root = match shared.get_or_open_receive_root().await {
        Ok(Some(r)) => r,
        Ok(None) => {
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                .await;
            return TransferState::Failed {
                reason: "receive_dir not configured".into(),
            };
        }
        Err(e) => {
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                .await;
            return TransferState::Failed {
                reason: format!("receive root open failed: {e}"),
            };
        }
    };
    let stage_res = tokio::task::spawn_blocking({
        let rr = recv_root.clone();
        let sk = staging_key.clone();
        move || rr.create_staged_transfer(&sk, payload_permit, lock_permit)
    })
    .await;
    let staged = match stage_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                .await;
            return TransferState::Failed {
                reason: format!("staging setup failed: {e}"),
            };
        }
        Err(e) => {
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                .await;
            return TransferState::Failed {
                reason: format!("staging worker panicked: {e}"),
            };
        }
    };

    let resume_commitment = if resume_enabled {
        match crate::resume_initial_receive::negotiate(
            shared,
            view,
            bao_root,
            wire_key,
            fsm,
            send,
            ctrl_rx,
            cancel_rx,
            recv_root.clone(),
            staged.staging_key.clone(),
        )
        .await
        {
            Ok(commitment) => commitment,
            Err(state) => {
                cleanup_staged_async(shared, recv_root, staged).await;
                return state;
            }
        }
    } else {
        None
    };

    let (staged, mut resume_state) = if let Some(commitment) = resume_commitment {
        match crate::resume_initial_receive::persist_commitment(
            shared,
            recv_root.clone(),
            staged,
            commitment,
            view.local_id,
            tid,
            send,
        )
        .await
        {
            Ok((staged, resume)) => (staged, Some(resume)),
            Err(state) => return state,
        }
    } else {
        (staged, None)
    };

    if let Some((record, _)) = resume_state.as_ref()
        && let Err(abort) = crate::resume_initial_receive::acknowledge_commitment(
            shared,
            record.commitment.id,
            send,
            cancel_rx,
        )
        .await
    {
        crate::resume_initial_receive::end_staged_setup(
            shared,
            recv_root,
            staged,
            resume_state,
            staging_permit,
            crate::resume_initial_receive::write_was_interrupted(&abort)
                && cancel_rx.borrow().is_none(),
        )
        .await;
        return match abort {
            ControlWriteAbort::Cancelled(reason) => TransferState::Cancelled {
                reason: format!("{reason:?}"),
            },
            ControlWriteAbort::Error(error) => TransferState::Failed {
                reason: format!("send resume acknowledgement failed: {error}"),
            },
        };
    }

    let data_rx = shared
        .transfer_registry
        .lock()
        .await
        .register_data_rendezvous(wire_key, TransferKind::SingleFile);
    let Ok(start) = fsm.on_local_start() else {
        drop(resume_state);
        cleanup_staged_async(shared, recv_root, staged).await;
        return TransferState::Failed {
            reason: "invalid receiver start transition".into(),
        };
    };
    if let Err(abort) = write_control_cancellable(
        send,
        &TransferMessage::Start(start),
        setup_timeout,
        cancel_rx,
    )
    .await
    {
        crate::resume_initial_receive::end_staged_setup(
            shared,
            recv_root,
            staged,
            resume_state,
            staging_permit,
            crate::resume_initial_receive::write_was_interrupted(&abort)
                && cancel_rx.borrow().is_none(),
        )
        .await;
        return match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                reason: format!("{r:?}"),
            },
            ControlWriteAbort::Error(e) => TransferState::Failed {
                reason: format!("send TransferStart failed: {e}"),
            },
        };
    }

    view.bao_root_hex = Some(hex::encode(bao_root));
    publish_transfer_state(shared, view, TransferState::Streaming).await;

    // Phase 3: Rendezvous uni Bao data stream and verify every block with exact P1-13 permits (512 KiB).
    let mut data_recv = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            drop(resume_state);
            cleanup_staged_async(shared, recv_root, staged).await;
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            return TransferState::Cancelled { reason: format!("{reason:?}") };
        }
        res = tokio::time::timeout(setup_timeout, data_rx) => match res {
            Ok(Ok(IncomingDataStream::SingleFile(stream))) => stream,
            _ => {
                drop(resume_state);
            cleanup_staged_async(shared, recv_root, staged).await;
                send_transfer_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return TransferState::Failed { reason: "timed out awaiting data stream".into() };
            }
        },
        remote = ctrl_rx.next_frame() => {
            let disconnected = matches!(remote, Err(crate::CoreError::Transport(_))) && cancel_rx.borrow().is_none();
            crate::resume_initial_receive::end_staged_setup(
                shared, recv_root, staged, resume_state, staging_permit, disconnected,
            ).await;
            return match remote {
                Ok(m) => handle_terminal_or_bad_recv_msg(fsm, &m, send, tid, setup_timeout, "AwaitingData").await,
                Err(e) => classify_control_read_error(e, send, tid, setup_timeout, "AwaitingData").await,
            };
        }
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let bytes_received = Arc::new(AtomicU64::new(0));
    let mut coalescer = ProgressCoalescer::new();
    let mut prog_tick = tokio::time::interval(PROGRESS_COALESCE_INTERVAL);
    prog_tick.tick().await;
    let mut last_seen = 0u64;
    let mut last_progress_at = Instant::now();
    let io_tracker = BlockingIoTracker::new();

    let mut stage = Some(staged);
    let mut cleanup_handle = None;
    let mut interrupted = false;
    let recv_outcome = {
        let mut src = IrohTransferSource(&mut data_recv);
        let total_bytes = view.total_bytes;
        let recv_fut = async {
            if let Some((record, proof)) = resume_state.as_mut() {
                let staged = stage.as_ref().expect("stage owned during streaming");
                use dropsite_protocol::file_resume::MissingFileRange;
                let ranges = (total_bytes != 0).then_some(MissingFileRange {
                    start: 0,
                    end: total_bytes,
                });
                return stream_recv_resume_verified(
                    &mut src,
                    staged,
                    proof,
                    record,
                    ranges.as_slice(),
                    &shared.budgets,
                    cancel_flag.clone(),
                    bytes_received.clone(),
                    io_tracker.clone(),
                )
                .await
                .map(|()| None);
            }
            let permit = shared
                .budgets
                .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)?;
            let (payload, payload_permit, handle) = stage
                .take()
                .expect("stage owned during streaming")
                .into_streaming_parts();
            cleanup_handle = Some(handle);
            stream_recv_verified_with_hooks(
                &mut src,
                bao_root,
                total_bytes,
                payload,
                payload_permit,
                cancel_flag.clone(),
                bytes_received.clone(),
                permit,
                io_tracker.clone(),
                shared.config.stream_io_fault_hooks,
            )
            .await
            .map(Some)
        };
        tokio::pin!(recv_fut);
        loop {
            tokio::select! {
                biased;
                Ok(()) = cancel_rx.changed() => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    break Err(TransferState::Cancelled { reason: format!("{reason:?}") });
                }
                res = &mut recv_fut => break match res {
                    Ok(pair) => Ok(pair),
                    Err(TransferError::IntegrityMismatch(m)) if m.contains("truncated/IO") => {
                        if let Ok(msg) = ctrl_rx.next_frame_with_timeout(Duration::from_millis(400)).await {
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
                    Err(TransferError::ResumeInterrupted) => {
                        interrupted = true;
                        Err(TransferState::Failed { reason: "resume data stream interrupted".into() })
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
                remote = ctrl_rx.next_frame() => {
                    interrupted = matches!(remote, Err(crate::CoreError::Transport(_)));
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
    let staged_ready = match recv_outcome {
        Ok(Some((payload, permit))) => cleanup_handle
            .take()
            .expect("legacy streaming cleanup handle")
            .reassemble(payload, permit),
        Ok(None) => stage.take().expect("resume streaming stage"),
        Err(term_state) => {
            let local_cancel = *cancel_rx.borrow();
            if let Some(reason) = local_cancel {
                send_transfer_cancel(send, tid, reason, setup_timeout).await;
            }
            let _ = data_recv.stop(5);
            io_tracker.wait_idle().await;
            if let Some(staged) = stage {
                if let Some((record, proof)) = resume_state {
                    drop(proof);
                    if interrupted && local_cancel.is_none() {
                        crate::resume_recovery::retain_interrupted(
                            shared,
                            recv_root,
                            staged,
                            record,
                            staging_permit,
                        )
                        .await;
                        return term_state;
                    }
                }
                cleanup_staged_async(shared, recv_root, staged).await;
            } else if let Some(handle) = cleanup_handle {
                cleanup_handle_async(shared, recv_root, handle).await;
            }
            return term_state;
        }
    };

    run_receiver_finalize(
        shared,
        negotiated_version,
        recv_root,
        staged_ready,
        bao_root,
        fsm,
        view,
        tid,
        send,
        ctrl_rx,
        cancel_rx,
        cancel_flag,
    )
    .await
}
