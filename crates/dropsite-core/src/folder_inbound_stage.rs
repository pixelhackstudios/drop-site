use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dropsite_protocol::{
    ErrorCode, FolderMessage, ReceiverFolderFsm, TransferCancelReason, TransferId,
    manifest_phase_deadline_secs, staging_phase_deadline_secs,
};
use dropsite_transfers::{
    BudgetedFolderManifest, ConfinedReceiveRoot, StagedFolderTransfer, StreamingManifestDecoder,
    TransferError, ValidatedFolderOffer,
};
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    BudgetedFolderFrame, FolderControlFrameReader, FolderControlFrameWriter,
    classify_folder_read_error, cleanup_staged_folder_async,
    handle_terminal_or_bad_folder_recv_msg, send_folder_cancel, send_folder_protocol_error,
};
use crate::transfer_io::{ControlWriteAbort, PREPARE_HEARTBEAT_INTERVAL};
use crate::transfer_state::{TransferState, TransferView};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn receive_and_decode_manifest(
    shared: &Arc<RuntimeShared>,
    validated: ValidatedFolderOffer,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> Result<BudgetedFolderManifest, TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let idle_timeout = shared.config.transfer_idle_timeout;
    let tid = validated.transfer_id;
    let overall_deadline = Instant::now()
        + Duration::from_secs(manifest_phase_deadline_secs(validated.manifest_bytes));

    let mut decoder = match StreamingManifestDecoder::new(validated, shared.budgets.clone()) {
        Ok(d) => Some(d),
        Err(e) => {
            send_folder_cancel(
                send,
                tid,
                TransferCancelReason::ResourceLimit,
                setup_timeout,
            )
            .await;
            return Err(TransferState::Cancelled {
                reason: format!("ManifestMemoryLimit: {e}"),
            });
        }
    };

    let mut received_manifest_bytes = 0u64;
    loop {
        let now = Instant::now();
        if now >= overall_deadline {
            send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
            return Err(TransferState::Failed {
                reason: "manifest phase deadline exceeded".into(),
            });
        }
        let step_wait = idle_timeout.min(overall_deadline.saturating_duration_since(now));
        let timer = tokio::time::sleep(step_wait);
        tokio::pin!(timer);

        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                send_folder_cancel(send, tid, reason, setup_timeout).await;
                return Err(TransferState::Cancelled { reason: format!("{reason:?}") });
            }
            () = &mut timer => {
                send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return Err(TransferState::Failed { reason: "manifest chunk inactivity timeout".into() });
            }
            remote = ctrl_rx.next_frame() => {
                let BudgetedFolderFrame { msg, _permit: frame_permit } = match remote {
                    Ok(f) => f,
                    Err(e) => return Err(classify_folder_read_error(e, send, tid, setup_timeout, "AwaitingManifest").await),
                };
                if let Err(e) = msg.validate_bounds() {
                    send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", setup_timeout).await;
                    return Err(TransferState::Failed { reason: format!("ProtocolViolation: {e}") });
                }
                match msg {
                    FolderMessage::ManifestChunk(chunk) => {
                        let is_last = match fsm.on_manifest_chunk(&chunk) {
                            Ok(last) => last,
                            Err(e) => {
                                send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid FolderManifestChunk", setup_timeout).await;
                                return Err(TransferState::Failed { reason: format!("ProtocolViolation: {e}") });
                            }
                        };
                        let chunk_len = chunk.data.len() as u64;
                        let mut dec = decoder.take().expect("decoder present");
                        // P1-01: Keep `frame_permit` alive across `spawn_blocking` until `chunk` drops.
                        let push_res = tokio::task::spawn_blocking(move || {
                            let res = dec.push_chunk(&chunk.data);
                            drop(chunk);
                            drop(frame_permit);
                            res?;
                            Ok::<_, TransferError>(dec)
                        })
                        .await;
                        match push_res {
                            Ok(Ok(d)) => decoder = Some(d),
                            Ok(Err(e)) => {
                                let code = match e {
                                    TransferError::BudgetExceeded(_) => TransferCancelReason::ResourceLimit,
                                    _ => TransferCancelReason::IntegrityFailed,
                                };
                                send_folder_cancel(send, tid, code, setup_timeout).await;
                                return Err(TransferState::Failed { reason: format!("manifest validation failed: {e}") });
                            }
                            Err(e) => {
                                send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                                return Err(TransferState::Failed { reason: format!("manifest decode worker panicked: {e}") });
                            }
                        }
                        received_manifest_bytes = received_manifest_bytes.saturating_add(chunk_len);
                        view.manifest_bytes_transferred = received_manifest_bytes;
                        if is_last {
                            mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                            let dec = decoder.take().expect("decoder present");
                            let fin_res = tokio::task::spawn_blocking(move || dec.finish()).await;
                            return match fin_res {
                                Ok(Ok(manifest)) => Ok(manifest),
                                Ok(Err(e)) => {
                                    send_folder_cancel(send, tid, TransferCancelReason::IntegrityFailed, setup_timeout).await;
                                    Err(TransferState::Failed { reason: format!("manifest commitment failed: {e}") })
                                }
                                Err(e) => {
                                    send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                                    Err(TransferState::Failed { reason: format!("manifest finish worker panicked: {e}") })
                                }
                            };
                        }
                    }
                    other => return Err(handle_terminal_or_bad_folder_recv_msg(fsm, &other, send, tid, setup_timeout, "AwaitingManifest").await),
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stage_manifest_directories(
    shared: &Arc<RuntimeShared>,
    recv_root: &Arc<ConfinedReceiveRoot>,
    staged: StagedFolderTransfer,
    manifest: &Arc<BudgetedFolderManifest>,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<StagedFolderTransfer, TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let dir_count = manifest.dirs().len() as u64;
    if dir_count == 0 {
        return Ok(staged);
    }
    let dirs_created = Arc::new(AtomicU64::new(0));
    let mut stage_task = tokio::task::spawn_blocking({
        let m = manifest.clone();
        let b = shared.budgets.clone();
        let cf = cancel_flag.clone();
        let dc = dirs_created.clone();
        move || {
            let res = staged.create_manifest_dirs(&m, &b, &cf, |n| dc.store(n, Ordering::Relaxed));
            (staged, res)
        }
    });

    let overall_deadline =
        tokio::time::sleep(Duration::from_secs(staging_phase_deadline_secs(dir_count)));
    tokio::pin!(overall_deadline);
    let mut hb_tick = tokio::time::interval(PREPARE_HEARTBEAT_INTERVAL);
    hb_tick.tick().await;
    let mut last_sent = 0u64;

    loop {
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                cancel_flag.store(true, Ordering::SeqCst);
                if let Ok((s, _)) = stage_task.await {
                    cleanup_staged_folder_async(shared, recv_root.clone(), s).await;
                }
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                send_folder_cancel(send, tid, reason, setup_timeout).await;
                return Err(TransferState::Cancelled { reason: format!("{reason:?}") });
            }
            () = &mut overall_deadline => {
                cancel_flag.store(true, Ordering::SeqCst);
                if let Ok((s, _)) = stage_task.await {
                    cleanup_staged_folder_async(shared, recv_root.clone(), s).await;
                }
                send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return Err(TransferState::Failed { reason: "folder directory staging deadline exceeded".into() });
            }
            res = &mut stage_task => match res {
                Ok((s, Ok(()))) => {
                    view.dirs_staged = dir_count;
                    mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    return Ok(s);
                }
                Ok((s, Err(TransferError::Cancelled))) => {
                    cleanup_staged_folder_async(shared, recv_root.clone(), s).await;
                    let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    send_folder_cancel(send, tid, reason, setup_timeout).await;
                    return Err(TransferState::Cancelled { reason: format!("{reason:?}") });
                }
                Ok((s, Err(e))) => {
                    cleanup_staged_folder_async(shared, recv_root.clone(), s).await;
                    send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                    return Err(TransferState::Failed { reason: format!("directory staging failed: {e}") });
                }
                Err(e) => {
                    send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
                    return Err(TransferState::Failed { reason: format!("directory staging worker panicked: {e}") });
                }
            },
            remote = ctrl_rx.next_frame() => {
                cancel_flag.store(true, Ordering::SeqCst);
                if let Ok((s, _)) = stage_task.await {
                    cleanup_staged_folder_async(shared, recv_root.clone(), s).await;
                }
                return Err(match remote {
                    Ok(f) => handle_terminal_or_bad_folder_recv_msg(fsm, &f.msg, send, tid, setup_timeout, "StagingDirs").await,
                    Err(e) => classify_folder_read_error(e, send, tid, setup_timeout, "StagingDirs").await,
                });
            }
            _ = hb_tick.tick() => {
                let cur = dirs_created.load(Ordering::Relaxed).min(dir_count);
                if cur > last_sent && cur <= dir_count
                    && let Ok(prog) = fsm.on_local_stage_progress(cur)
                {
                    last_sent = cur;
                    view.dirs_staged = cur;
                    mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    if let Err(abort) = send.write_cbor_cancellable(&FolderMessage::StageProgress(prog), setup_timeout, cancel_rx).await {
                        cancel_flag.store(true, Ordering::SeqCst);
                        if let Ok((s, _)) = stage_task.await {
                            cleanup_staged_folder_async(shared, recv_root.clone(), s).await;
                        }
                        return Err(match abort {
                            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled { reason: format!("{r:?}") },
                            ControlWriteAbort::Error(e) => TransferState::Failed { reason: format!("send StageProgress failed: {e}") },
                        });
                    }
                }
            }
        }
    }
}
