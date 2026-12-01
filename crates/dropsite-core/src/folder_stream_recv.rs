use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dropsite_protocol::{
    ErrorCode, FolderMessage, ReceiverFolderFsm, TransferCancelReason, TransferId,
    audit_phase_deadline_secs,
};
use dropsite_transfers::{
    BlockingIoTracker, BudgetedFolderManifest, ConfinedReceiveRoot, RECEIVER_STREAM_BUFFER_BYTES,
    StagedFolderTransfer, TransferError, stream_recv_folder_resume_initial,
    stream_recv_folder_verified,
};
use tokio::sync::{oneshot, watch};

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    BudgetedFolderFrame, FolderControlFrameReader, FolderControlFrameWriter,
    PrefixedIrohTransferSource, classify_folder_read_error, cleanup_staged_folder_async,
    handle_terminal_or_bad_folder_recv_msg, send_folder_cancel, send_folder_protocol_error,
};
use crate::folder_resume_initial::discard_resume_on_terminal;
use crate::folder_resume_initial_receive::InitialReceiverResume;
use crate::folder_resume_retained::InitialFolderResumeOwnership;
use crate::folder_stream_recv_fin::{VerifiedFolder, run_folder_receiver_finalize};
use crate::transfer_io::{
    IrohTransferSource, PROGRESS_COALESCE_INTERVAL, PrepareProgressLimiter, ProgressCoalescer,
};
use crate::transfer_registry::IncomingDataStream;
use crate::transfer_state::{TransferState, TransferView};
use crate::transfer_stream_recv_fin::record_staging_cleanup_error;

/// Receive verified folder stream (`0x07`) while monitoring rate-limited sender liveness frames
/// (`FolderPrepareProgress` + `FolderAuditProgress`) with an independent absolute audit deadline
/// (`P2-1`), then hand off to durable folder finalization.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_folder_receiver_streaming(
    shared: &Arc<RuntimeShared>,
    recv_root: Arc<ConfinedReceiveRoot>,
    staged: Arc<StagedFolderTransfer>,
    manifest: Arc<BudgetedFolderManifest>,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    mut data_rx: oneshot::Receiver<IncomingDataStream>,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    cancel_flag: Arc<AtomicBool>,
    resume: Option<InitialReceiverResume>,
    ownership: Option<InitialFolderResumeOwnership>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let idle_timeout = shared.config.transfer_idle_timeout;
    let mut prep_limiter = PrepareProgressLimiter::new();
    let mut audit_limiter = PrepareProgressLimiter::new();
    let mut audit_deadline: Option<Instant> = None;
    let total_entries =
        (manifest.files().len() as u64).saturating_add(manifest.dirs().len() as u64);
    let mut last_progress_at = Instant::now();

    let data_deadline = tokio::time::sleep(setup_timeout);
    tokio::pin!(data_deadline);
    let (header_frame, mut data_recv) = loop {
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                let term = TransferState::Cancelled { reason: format!("{reason:?}") };
                release_stage(shared, recv_root, staged, ownership, discard_resume_on_terminal(&term)).await;
                send_folder_cancel(send, tid, reason, setup_timeout).await;
                return term;
            }
            res = &mut data_rx => match res {
                Ok(IncomingDataStream::Folder { header_frame, stream }) => break (header_frame, stream),
                _ => {
                    release_stage(shared, recv_root, staged, ownership, false).await;
                    send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                    return TransferState::Failed { reason: "folder data rendezvous closed".into() };
                }
            },
            () = &mut data_deadline => {
                release_stage(shared, recv_root, staged, ownership, false).await;
                send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return TransferState::Failed { reason: "timed out awaiting folder data stream".into() };
            }
            remote = ctrl_rx.next_frame() => {
                if let Err(term) = handle_streaming_ctrl_frame(
                    shared, &manifest, fsm, view, tid, send, remote,
                    &mut prep_limiter, &mut audit_limiter, &mut last_progress_at,
                    &mut audit_deadline, total_entries,
                ).await {
                    release_stage(shared, recv_root, staged, ownership, discard_resume_on_terminal(&term)).await;
                    return term;
                }
            }
        }
    };

    let Ok(buf_permit) = shared
        .budgets
        .try_reserve_buffer_bytes(RECEIVER_STREAM_BUFFER_BYTES)
    else {
        let _ = data_recv.stop(5);
        release_stage(shared, recv_root, staged, ownership, false).await;
        send_folder_cancel(
            send,
            tid,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "BufferPoolLimit".into(),
        };
    };

    let bytes_received = Arc::new(AtomicU64::new(0));
    let mut coalescer = ProgressCoalescer::new();
    let mut prog_tick = tokio::time::interval(PROGRESS_COALESCE_INTERVAL);
    prog_tick.tick().await;
    let mut last_seen = 0u64;
    let io_tracker = BlockingIoTracker::new();

    let recv_outcome: Result<VerifiedFolder, TransferState> = {
        let worker_cancel = cancel_flag.clone();
        let worker_received = bytes_received.clone();
        let tracker = io_tracker.clone();
        let recv_fut = async {
            if let Some(resume) = resume {
                let _buffer = buf_permit;
                let mut src = IrohTransferSource(&mut data_recv);
                #[cfg(test)]
                let mut src = InterruptFolderPayload {
                    source: &mut src,
                    received: &worker_received.clone(),
                    at: shared.config.interrupt_folder_payload_at,
                    on_interrupt: shared.config.folder_payload_interrupt_hook.as_deref(),
                };
                let tree_root = resume.record.commitment.tree_root;
                let durability = stream_recv_folder_resume_initial(
                    &mut src,
                    resume.record,
                    manifest.clone(),
                    staged.clone(),
                    resume.catalog,
                    shared.budgets.clone(),
                    resume.durability,
                    worker_cancel,
                    worker_received,
                    tracker,
                )
                .await?;
                Ok(VerifiedFolder {
                    tree_root,
                    files_durability: durability,
                    file_roots: None,
                })
            } else {
                let mut src = PrefixedIrohTransferSource::new(header_frame, &mut data_recv);
                let result = stream_recv_folder_verified(
                    &mut src,
                    tid,
                    &manifest,
                    staged.clone(),
                    shared.budgets.clone(),
                    buf_permit,
                    worker_cancel,
                    worker_received,
                    tracker,
                    shared.config.stream_io_fault_hooks,
                )
                .await?;
                Ok(VerifiedFolder {
                    tree_root: result.tree_root,
                    files_durability: result.files_durability,
                    file_roots: Some(result.file_roots),
                })
            }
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
                    Ok(r) => Ok(r),
                    Err(TransferError::IntegrityMismatch(m)) => {
                        if let Ok(f) = ctrl_rx.next_frame_with_timeout(Duration::from_millis(400)).await {
                            Err(handle_terminal_or_bad_folder_recv_msg(fsm, &f.msg, send, tid, setup_timeout, "Streaming").await)
                        } else {
                            send_folder_cancel(send, tid, TransferCancelReason::IntegrityFailed, setup_timeout).await;
                            Err(TransferState::Failed { reason: format!("IntegrityFailed: {m}") })
                        }
                    }
                    Err(TransferError::Protocol(e)) => {
                        send_folder_cancel(send, tid, TransferCancelReason::ProtocolError, setup_timeout).await;
                        Err(TransferState::Cancelled { reason: format!("ProtocolError: {e}") })
                    }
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
                        send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                        Err(TransferState::Failed { reason: format!("folder streaming recv error: {e}") })
                    }
                },
                remote = ctrl_rx.next_frame() => {
                    if let Err(term) = handle_streaming_ctrl_frame(
                        shared, &manifest, fsm, view, tid, send, remote,
                        &mut prep_limiter, &mut audit_limiter, &mut last_progress_at,
                        &mut audit_deadline, total_entries,
                    ).await {
                        cancel_flag.store(true, Ordering::SeqCst);
                        break Err(term);
                    }
                }
                _ = prog_tick.tick() => {
                    // P2-1: Enforce absolute audit-phase deadline independently of payload progress.
                    if audit_deadline.is_some_and(|d| Instant::now() >= d) {
                        cancel_flag.store(true, Ordering::SeqCst);
                        send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                        break Err(TransferState::Failed { reason: "folder audit phase deadline exceeded".into() });
                    }
                    let cur = bytes_received.load(Ordering::Relaxed);
                    if cur > last_seen {
                        last_seen = cur;
                        last_progress_at = Instant::now();
                        coalescer.maybe_emit(shared, view, cur).await;
                    } else if last_progress_at.elapsed() >= idle_timeout {
                        cancel_flag.store(true, Ordering::SeqCst);
                        send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                        break Err(TransferState::Failed { reason: "folder streaming idle timeout".into() });
                    }
                }
            }
        }
    };

    let recv_res = match recv_outcome {
        Ok(r) => r,
        Err(term_state) => {
            let local_cancel = *cancel_rx.borrow();
            if let Some(reason) = local_cancel {
                send_folder_cancel(send, tid, reason, setup_timeout).await;
            }
            let _ = data_recv.stop(5);
            io_tracker.wait_idle().await;
            release_stage(
                shared,
                recv_root,
                staged,
                ownership,
                discard_resume_on_terminal(&term_state),
            )
            .await;
            drop(manifest);
            return term_state;
        }
    };

    io_tracker.wait_idle().await;
    let Ok(staged_owned) = Arc::try_unwrap(staged) else {
        drop(recv_res.file_roots);
        drop(manifest);
        return TransferState::Failed {
            reason: "staged folder handle unexpectedly shared".into(),
        };
    };

    let terminal = run_folder_receiver_finalize(
        shared,
        recv_root.clone(),
        staged_owned,
        manifest,
        recv_res,
        fsm,
        view,
        tid,
        send,
        ctrl_rx,
        cancel_rx,
        cancel_flag,
    )
    .await;
    if let Some(ownership) = ownership {
        return crate::folder_resume_retained::settle_after_finalize(
            shared, recv_root, ownership, terminal,
        )
        .await;
    }
    terminal
}

pub(crate) async fn release_stage(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    stage: Arc<StagedFolderTransfer>,
    ownership: Option<InitialFolderResumeOwnership>,
    discard: bool,
) {
    let stage = match Arc::try_unwrap(stage) {
        Ok(stage) => stage,
        Err(stage) => {
            record_staging_cleanup_error(
                shared,
                &stage.staging_key,
                "staged folder worker still active".into(),
            )
            .await;
            return;
        }
    };
    match ownership {
        Some(ownership) => {
            crate::folder_resume_retained::release(shared, root, stage, ownership, discard).await;
        }
        None => {
            cleanup_staged_folder_async(shared, root, stage).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_streaming_ctrl_frame(
    shared: &Arc<RuntimeShared>,
    manifest: &Arc<BudgetedFolderManifest>,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut FolderControlFrameWriter,
    remote: Result<BudgetedFolderFrame, crate::CoreError>,
    prep_limiter: &mut PrepareProgressLimiter,
    audit_limiter: &mut PrepareProgressLimiter,
    last_progress_at: &mut Instant,
    audit_deadline: &mut Option<Instant>,
    total_entries: u64,
) -> Result<(), TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let frame = match remote {
        Ok(f) => f,
        Err(e) => {
            return Err(classify_folder_read_error(e, send, tid, setup_timeout, "Streaming").await);
        }
    };
    if let Err(e) = frame.msg.validate_bounds() {
        send_folder_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "bounds violation",
            setup_timeout,
        )
        .await;
        return Err(TransferState::Failed {
            reason: format!("ProtocolViolation: {e}"),
        });
    }
    match frame.msg {
        FolderMessage::PrepareProgress(p) => {
            if !prep_limiter.try_consume() {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "FolderPrepareProgress rate limit exceeded",
                    setup_timeout,
                )
                .await;
                return Err(TransferState::Failed {
                    reason: "ProtocolViolation: FolderPrepareProgress rate limit exceeded".into(),
                });
            }
            let fsize = manifest
                .files()
                .get(p.entry_index as usize)
                .map_or(0, |f| f.size);
            if let Err(e) = fsm.on_prepare_progress(&p, fsize) {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid FolderPrepareProgress",
                    setup_timeout,
                )
                .await;
                return Err(TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                });
            }
            *last_progress_at = Instant::now();
            view.prep_entry_index = Some(p.entry_index);
            view.bytes_prepared = p.file_hashed_bytes;
            mutate_snapshot(shared, |st| {
                st.active_transfers.insert(view.local_id, view.clone());
            })
            .await;
            Ok(())
        }
        FolderMessage::AuditProgress(a) => {
            if !audit_limiter.try_consume() {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "FolderAuditProgress rate limit exceeded",
                    setup_timeout,
                )
                .await;
                return Err(TransferState::Failed {
                    reason: "ProtocolViolation: FolderAuditProgress rate limit exceeded".into(),
                });
            }
            if let Err(e) = fsm.on_audit_progress(&a) {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid FolderAuditProgress",
                    setup_timeout,
                )
                .await;
                return Err(TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                });
            }
            let deadline = *audit_deadline.get_or_insert_with(|| {
                Instant::now() + Duration::from_secs(audit_phase_deadline_secs(total_entries))
            });
            if Instant::now() >= deadline {
                send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return Err(TransferState::Failed {
                    reason: "folder audit phase deadline exceeded".into(),
                });
            }
            *last_progress_at = Instant::now();
            view.entries_audited = a.entries_audited;
            mutate_snapshot(shared, |st| {
                st.active_transfers.insert(view.local_id, view.clone());
            })
            .await;
            Ok(())
        }
        other => Err(handle_terminal_or_bad_folder_recv_msg(
            fsm,
            &other,
            send,
            tid,
            setup_timeout,
            "Streaming",
        )
        .await),
    }
}

#[cfg(test)]
struct InterruptFolderPayload<'a, S> {
    source: &'a mut S,
    received: &'a AtomicU64,
    at: Option<u64>,
    on_interrupt: Option<&'a (dyn Fn() + Send + Sync)>,
}

#[cfg(test)]
impl<S: dropsite_transfers::TransferDataSource> dropsite_transfers::TransferDataSource
    for InterruptFolderPayload<'_, S>
{
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self
            .at
            .is_some_and(|limit| self.received.load(Ordering::Relaxed) >= limit)
        {
            if let Some(on_interrupt) = self.on_interrupt {
                on_interrupt();
            }
            return Err(TransferError::ResumeInterrupted);
        }
        self.source.read(buf).await
    }
}
