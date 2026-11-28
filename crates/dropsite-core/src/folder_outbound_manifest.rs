use std::sync::Arc;
use std::time::{Duration, Instant};

use dropsite_protocol::{
    MAX_MANIFEST_CHUNK_BYTES, SenderFolderFsm, TransferCancelReason, TransferId,
    manifest_phase_deadline_secs,
};
use dropsite_transfers::{
    BudgetedManifestChunk, CanonicalManifestEncoder, ScannedFolderPlan, TransferError,
};
use tokio::sync::{mpsc, watch};

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, classify_folder_read_error,
    handle_terminal_or_bad_folder_sender_msg, send_folder_cancel,
};
use crate::folder_wire::{encode_budgeted_manifest_chunk_frame, is_budget_error};
use crate::transfer_io::ControlWriteAbort;
use crate::transfer_state::{TransferState, TransferView};

/// Stream canonical manifest chunks off async workers via bounded `mpsc(2)` backpressure with
/// zero-copy budgeted wire-frame serialization (`P1-01`), framing-safe interrupted-write handling
/// (`P1-05`), and `manifest_phase_deadline_secs` / per-chunk timeouts (`PROTOCOL.md` §6.3).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_canonical_manifest_stream(
    shared: &Arc<RuntimeShared>,
    plan: &Arc<ScannedFolderPlan>,
    fsm: &mut SenderFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> Result<(), TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let chunk_timeout = shared.config.transfer_idle_timeout;
    let overall_deadline =
        Instant::now() + Duration::from_secs(manifest_phase_deadline_secs(plan.manifest_bytes()));

    let (tx, mut rx) = mpsc::channel::<Result<BudgetedManifestChunk, TransferError>>(2);
    let enc_task = tokio::task::spawn_blocking({
        let plan_c = plan.clone();
        let budgets = shared.budgets.clone();
        move || -> Result<(u64, [u8; 32]), TransferError> {
            let mut enc = CanonicalManifestEncoder::new(
                plan_c.root_name(),
                plan_c.dirs(),
                plan_c.files(),
                budgets,
                MAX_MANIFEST_CHUNK_BYTES,
            )?;
            while let Some(chunk) = enc.next_chunk()? {
                if tx.blocking_send(Ok(chunk)).is_err() {
                    break;
                }
            }
            Ok((enc.emitted_bytes(), enc.finalize_hash()))
        }
    });

    let mut sent_bytes = 0u64;
    let mut abort_state: Option<TransferState> = None;

    while let Some(chunk_res) = {
        let now = Instant::now();
        if now >= overall_deadline {
            abort_state = Some(TransferState::Failed {
                reason: "sender manifest phase deadline exceeded".into(),
            });
            None
        } else {
            let step = chunk_timeout.min(overall_deadline.saturating_duration_since(now));
            let timer = tokio::time::sleep(step);
            tokio::pin!(timer);
            tokio::select! {
                biased;
                Ok(()) = cancel_rx.changed() => {
                    let r = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                    send_folder_cancel(send, tid, r, setup_timeout).await;
                    abort_state = Some(TransferState::Cancelled { reason: format!("{r:?}") });
                    None
                }
                remote = ctrl_rx.next_frame() => {
                    abort_state = Some(match remote {
                        Ok(f) => handle_terminal_or_bad_folder_sender_msg(fsm, &f.msg, send, tid, setup_timeout, "SendingManifest").await,
                        Err(e) => classify_folder_read_error(e, send, tid, setup_timeout, "SendingManifest").await,
                    });
                    None
                }
                () = &mut timer => {
                    send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                    abort_state = Some(TransferState::Failed { reason: "sender manifest chunk write timed out".into() });
                    None
                }
                item = rx.recv() => item,
            }
        }
    } {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                send_folder_cancel(
                    send,
                    tid,
                    TransferCancelReason::ResourceLimit,
                    setup_timeout,
                )
                .await;
                abort_state = Some(TransferState::Failed {
                    reason: format!("manifest encode failed: {e}"),
                });
                break;
            }
        };
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            drop(chunk);
            send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
            abort_state = Some(TransferState::Failed {
                reason: "sender manifest phase deadline exceeded".into(),
            });
            break;
        }
        // P1-01: Move chunk payload without copying and account for CBOR + framed wire buffer.
        let (frame, chunk_len, frame_permit) =
            match encode_budgeted_manifest_chunk_frame(tid, chunk, &shared.budgets) {
                Ok(triple) => triple,
                Err(e) => {
                    let code = if is_budget_error(&e) {
                        TransferCancelReason::ResourceLimit
                    } else {
                        TransferCancelReason::StorageError
                    };
                    send_folder_cancel(send, tid, code, setup_timeout).await;
                    abort_state = Some(if is_budget_error(&e) {
                        TransferState::Cancelled {
                            reason: format!("ManifestMemoryLimit: {e}"),
                        }
                    } else {
                        TransferState::Failed {
                            reason: format!("manifest frame encode failed: {e}"),
                        }
                    });
                    break;
                }
            };

        let write_timeout = chunk_timeout.min(rem);
        // P1-05: If `ctrl_rx` fires while a framed write is partially transmitted, drop the write
        // future and call `send.abort_if_dirty(4)` BEFORE any handler attempts a subsequent write.
        let write_res = tokio::select! {
            biased;
            remote = ctrl_rx.next_frame() => {
                drop(frame);
                drop(frame_permit);
                send.abort_if_dirty(4);
                abort_state = Some(match remote {
                    Ok(f) => handle_terminal_or_bad_folder_sender_msg(fsm, &f.msg, send, tid, setup_timeout, "SendingManifest").await,
                    Err(e) => classify_folder_read_error(e, send, tid, setup_timeout, "SendingManifest").await,
                });
                break;
            }
            res = send.write_raw_frame_cancellable(&frame, write_timeout, cancel_rx) => res,
        };
        drop(frame);
        drop(frame_permit);
        if let Err(abort) = write_res {
            abort_state = Some(match abort {
                ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                    reason: format!("{r:?}"),
                },
                ControlWriteAbort::Error(e) => TransferState::Failed {
                    reason: format!("send FolderManifestChunk failed: {e}"),
                },
            });
            break;
        }
        sent_bytes = sent_bytes.saturating_add(chunk_len);
        view.manifest_bytes_transferred = sent_bytes;
    }

    drop(rx);
    let enc_res = enc_task.await;
    if let Some(term) = abort_state {
        return Err(term);
    }
    match enc_res {
        Ok(Ok((emitted, hash)))
            if emitted == plan.manifest_bytes() && hash == plan.manifest_hash() => {}
        Ok(Ok(_)) => {
            send_folder_cancel(
                send,
                tid,
                TransferCancelReason::IntegrityFailed,
                setup_timeout,
            )
            .await;
            return Err(TransferState::Failed {
                reason: "encoded manifest diverged from scanned commitment".into(),
            });
        }
        Ok(Err(e)) => {
            send_folder_cancel(
                send,
                tid,
                TransferCancelReason::ResourceLimit,
                setup_timeout,
            )
            .await;
            return Err(TransferState::Failed {
                reason: format!("manifest encoder failed: {e}"),
            });
        }
        Err(e) => {
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return Err(TransferState::Failed {
                reason: format!("manifest encoder panicked: {e}"),
            });
        }
    }
    if fsm.on_manifest_sent().is_err() {
        return Err(TransferState::Failed {
            reason: "invalid sender manifest_sent transition".into(),
        });
    }
    mutate_snapshot(shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;
    Ok(())
}
