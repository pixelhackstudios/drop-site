use std::sync::Arc;
use std::time::{Duration, Instant};

use dropsite_protocol::{
    FolderManifestChunk, FolderMessage, MAX_MANIFEST_CHUNK_BYTES, SenderFolderFsm,
    TransferCancelReason, TransferId, manifest_phase_deadline_secs,
};
use dropsite_transfers::{
    BudgetedManifestChunk, CanonicalManifestEncoder, ScannedFolderPlan, TransferError,
};
use dropsite_transport::IrohSendStream;
use tokio::sync::{mpsc, watch};

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    FolderControlFrameReader, classify_folder_read_error, handle_terminal_or_bad_folder_sender_msg,
    send_folder_cancel,
};
use crate::transfer_io::{ControlWriteAbort, write_control_cancellable};
use crate::transfer_state::{TransferState, TransferView};

/// Stream canonical manifest chunks off async workers via bounded `mpsc(2)` backpressure,
/// enforcing `manifest_phase_deadline_secs` and per-chunk timeouts (`PROTOCOL.md` §6.3).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_canonical_manifest_stream(
    shared: &Arc<RuntimeShared>,
    plan: &Arc<ScannedFolderPlan>,
    fsm: &mut SenderFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> Result<(), TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let chunk_timeout = shared.config.transfer_idle_timeout;
    let overall_deadline = Instant::now() + Duration::from_secs(manifest_phase_deadline_secs(plan.manifest_bytes()));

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
            abort_state = Some(TransferState::Failed { reason: "sender manifest phase deadline exceeded".into() });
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
                        Ok(m) => handle_terminal_or_bad_folder_sender_msg(fsm, &m, send, tid, setup_timeout, "SendingManifest").await,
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
                send_folder_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
                abort_state = Some(TransferState::Failed { reason: format!("manifest encode failed: {e}") });
                break;
            }
        };
        let chunk_len = chunk.data().len() as u64;
        let msg = FolderMessage::ManifestChunk(FolderManifestChunk {
            transfer_id: tid,
            seq: chunk.seq(),
            data: chunk.data().to_vec(),
            is_last: chunk.is_last(),
        });
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            drop(chunk);
            send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
            abort_state = Some(TransferState::Failed { reason: "sender manifest phase deadline exceeded".into() });
            break;
        }
        let write_timeout = chunk_timeout.min(rem);
        let write_res = tokio::select! {
            biased;
            remote = ctrl_rx.next_frame() => {
                drop(chunk);
                abort_state = Some(match remote {
                    Ok(m) => handle_terminal_or_bad_folder_sender_msg(fsm, &m, send, tid, setup_timeout, "SendingManifest").await,
                    Err(e) => classify_folder_read_error(e, send, tid, setup_timeout, "SendingManifest").await,
                });
                break;
            }
            res = write_control_cancellable(send, &msg, write_timeout, cancel_rx) => res,
        };
        drop(chunk);
        if let Err(abort) = write_res {
            abort_state = Some(match abort {
                ControlWriteAbort::Cancelled(r) => TransferState::Cancelled { reason: format!("{r:?}") },
                ControlWriteAbort::Error(e) => TransferState::Failed { reason: format!("send FolderManifestChunk failed: {e}") },
            });
            break;
        }
        sent_bytes = sent_bytes.saturating_add(chunk_len);
        view.bytes_prepared = sent_bytes;
    }

    drop(rx);
    let enc_res = enc_task.await;
    if let Some(term) = abort_state {
        return Err(term);
    }
    match enc_res {
        Ok(Ok((emitted, hash))) if emitted == plan.manifest_bytes() && hash == plan.manifest_hash() => {}
        Ok(Ok(_)) => {
            send_folder_cancel(send, tid, TransferCancelReason::IntegrityFailed, setup_timeout).await;
            return Err(TransferState::Failed { reason: "encoded manifest diverged from scanned commitment".into() });
        }
        Ok(Err(e)) => {
            send_folder_cancel(send, tid, TransferCancelReason::ResourceLimit, setup_timeout).await;
            return Err(TransferState::Failed { reason: format!("manifest encoder failed: {e}") });
        }
        Err(e) => {
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            return Err(TransferState::Failed { reason: format!("manifest encoder panicked: {e}") });
        }
    }
    if fsm.on_manifest_sent().is_err() {
        return Err(TransferState::Failed { reason: "invalid sender manifest_sent transition".into() });
    }
    mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
    Ok(())
}
