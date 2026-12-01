use std::sync::Arc;
use std::time::{Duration, Instant};

use dropsite_protocol::{
    ErrorCode, FolderMessage, FolderOffer, SenderFolderFsm, TransferCancelReason, TransferId,
    finalize_phase_deadline_secs, staging_phase_deadline_secs,
};
use dropsite_transfers::{OutboundPrepPermit, ScannedFolderPlan};
use dropsite_transport::IrohConnection;
use tokio::sync::watch;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, check_folder_auth_or_cancel,
    classify_folder_read_error, handle_terminal_or_bad_folder_sender_msg, send_folder_cancel,
    send_folder_protocol_error,
};
use crate::folder_outbound_manifest::send_canonical_manifest_stream;
use crate::folder_resume_initial::{
    InitialFolderResumeIo, discard_resume_on_terminal, prepare_sender, remove_sender_record,
};
use crate::folder_stream_send::run_folder_sender_streaming;
use crate::transfer_io::{PrepareProgressLimiter, publish_transfer_state};
use crate::transfer_state::{TransferState, TransferView, WireTransferKey};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_post_accept_folder_sender(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    plan: Arc<ScannedFolderPlan>,
    fsm: &mut SenderFolderFsm,
    view: &mut TransferView,
    key: WireTransferKey,
    resume_offer: Option<FolderOffer>,
    prep_permit: OutboundPrepPermit,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let peer_id = view.peer_device_id;
    let tid = key.transfer_id;

    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        drop(prep_permit);
        send_folder_cancel(
            send,
            tid,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "ResourceLimit".into(),
        };
    };
    drop(prep_permit);
    if let Some(term) =
        check_folder_auth_or_cancel(shared, view.local_id, peer_id, send, tid, setup_timeout).await
    {
        return term;
    }

    publish_transfer_state(shared, view, TransferState::Preparing).await;

    if let Err(term) =
        send_canonical_manifest_stream(shared, &plan, fsm, view, tid, send, ctrl_rx, cancel_rx)
            .await
    {
        return term;
    }
    if let Err(term) =
        await_folder_start(shared, &plan, fsm, view, tid, send, ctrl_rx, cancel_rx).await
    {
        return term;
    }
    if let Some(term) =
        check_folder_auth_or_cancel(shared, view.local_id, peer_id, send, tid, setup_timeout).await
    {
        return term;
    }

    let resume = if let Some(offer) = resume_offer {
        let mut io = InitialFolderResumeIo {
            shared,
            key,
            send,
            recv: ctrl_rx,
            cancel: cancel_rx,
        };
        match prepare_sender(&mut io, view, offer, plan.clone()).await {
            Ok(resume) => resume,
            Err(term) => return term,
        }
    } else {
        None
    };
    let cleanup = resume.as_ref().map(|resume| resume.cleanup_handle());
    let state = run_folder_sender_streaming(
        shared,
        conn,
        plan,
        fsm,
        view,
        tid,
        send,
        ctrl_rx,
        cancel_rx,
        resume.map(|resume| resume.catalog),
    )
    .await;
    if let Some(handle) = cleanup
        && discard_resume_on_terminal(&state)
    {
        remove_sender_record(handle).await;
    }
    if shared.config.handshake_policy().advertise_folder_resume {
        crate::resume_commands::publish_resumable(shared).await;
    }
    state
}

#[allow(clippy::too_many_arguments)]
async fn await_folder_start(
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
    let idle_timeout = shared.config.transfer_idle_timeout;
    let overall_deadline =
        Instant::now() + Duration::from_secs(staging_phase_deadline_secs(plan.dirs().len() as u64));
    let mut stage_limiter = PrepareProgressLimiter::new();

    loop {
        let now = Instant::now();
        if now >= overall_deadline {
            send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
            return Err(TransferState::Failed {
                reason: "receiver directory staging deadline exceeded".into(),
            });
        }
        let wait = idle_timeout.min(overall_deadline.saturating_duration_since(now));
        let timer = tokio::time::sleep(wait);
        tokio::pin!(timer);

        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                let r = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                send_folder_cancel(send, tid, r, setup_timeout).await;
                return Err(TransferState::Cancelled { reason: format!("{r:?}") });
            }
            () = &mut timer => {
                send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return Err(TransferState::Failed { reason: "timed out awaiting FolderStart".into() });
            }
            remote = ctrl_rx.next_frame() => {
                let frame = match remote {
                    Ok(f) => f,
                    Err(e) => return Err(classify_folder_read_error(e, send, tid, setup_timeout, "AwaitingStart").await),
                };
                if let Err(e) = frame.msg.validate_bounds() {
                    send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", setup_timeout).await;
                    return Err(TransferState::Failed { reason: format!("ProtocolViolation: {e}") });
                }
                match frame.msg {
                    FolderMessage::StageProgress(p) => {
                        if !stage_limiter.try_consume() {
                            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "FolderStageProgress rate limit exceeded", setup_timeout).await;
                            return Err(TransferState::Failed { reason: "ProtocolViolation: FolderStageProgress rate limit exceeded".into() });
                        }
                        if let Err(e) = fsm.on_stage_progress(&p) {
                            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid FolderStageProgress", setup_timeout).await;
                            return Err(TransferState::Failed { reason: format!("ProtocolViolation: {e}") });
                        }
                        view.dirs_staged = p.dirs_created;
                        mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    }
                    FolderMessage::Start(s) => match fsm.on_start(&s) {
                        Ok(()) => return Ok(()),
                        Err(e) => {
                            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid FolderStart", setup_timeout).await;
                            return Err(TransferState::Failed { reason: format!("ProtocolViolation: {e}") });
                        }
                    },
                    other => return Err(handle_terminal_or_bad_folder_sender_msg(fsm, &other, send, tid, setup_timeout, "AwaitingStart").await),
                }
            }
        }
    }
}

/// Phase 4 sender wait for authoritative `FolderComplete` after data FIN.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn await_folder_sender_complete(
    shared: &Arc<RuntimeShared>,
    dir_count: u64,
    tree_root: [u8; 32],
    fsm: &mut SenderFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    if fsm.on_stream_finished(tree_root).is_err() {
        return TransferState::Failed {
            reason: "invalid sender folder finalizing transition".into(),
        };
    }
    view.bao_root_hex = Some(hex::encode(tree_root));
    view.bytes_transferred = view.total_bytes;
    publish_transfer_state(shared, view, TransferState::Finalizing).await;

    let overall_deadline =
        Instant::now() + Duration::from_secs(finalize_phase_deadline_secs(dir_count));
    let mut fin_limiter = PrepareProgressLimiter::new();

    loop {
        let now = Instant::now();
        if now >= overall_deadline {
            return TransferState::CompletionUncertain {
                reason: "overall finalize phase deadline exceeded before FolderComplete".into(),
            };
        }
        let wait = shared
            .config
            .finalize_ack_timeout
            .min(overall_deadline.saturating_duration_since(now));
        let timer = tokio::time::sleep(wait);
        tokio::pin!(timer);

        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                send_folder_cancel(send, tid, reason, setup_timeout).await;
                return TransferState::CompletionUncertain {
                    reason: format!("local cancel ({reason:?}) after folder data FIN; remote state uncertain"),
                };
            }
            () = &mut timer => {
                return TransferState::CompletionUncertain {
                    reason: "timed out after folder data FIN before FolderComplete".into(),
                };
            }
            res = ctrl_rx.next_frame() => match res {
                Ok(f) => match f.msg {
                    FolderMessage::FinalizeProgress(p) => {
                        if !fin_limiter.try_consume() {
                            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "FolderFinalizeProgress rate limit exceeded", setup_timeout).await;
                            return TransferState::Failed { reason: "ProtocolViolation: FolderFinalizeProgress rate limit exceeded".into() };
                        }
                        if let Err(e) = fsm.on_finalize_progress(&p) {
                            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid FolderFinalizeProgress", setup_timeout).await;
                            return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                        }
                        view.dirs_synced = p.dirs_synced;
                        mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    }
                    FolderMessage::Complete(c) => match fsm.on_complete(&c) {
                        Ok(durability) => {
                            view.durability = Some(durability);
                            return TransferState::Completed { final_name: view.file_name.clone(), durability };
                        }
                        Err(e) => {
                            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid FolderComplete", setup_timeout).await;
                            return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                        }
                    },
                    m => return handle_terminal_or_bad_folder_sender_msg(fsm, &m, send, tid, setup_timeout, "Finalizing").await,
                },
                Err(CoreError::Protocol(e)) => {
                    send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "malformed frame awaiting FolderComplete", setup_timeout).await;
                    return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
                }
                Err(e) => {
                    return TransferState::CompletionUncertain {
                        reason: format!("link closed after folder data FIN before FolderComplete: {e}"),
                    };
                }
            }
        }
    }
}
