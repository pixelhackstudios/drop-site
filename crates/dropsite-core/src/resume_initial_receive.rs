use crate::engine::RuntimeShared;
use crate::transfer_inbound_active::{send_protocol_error, send_transfer_cancel};
use crate::transfer_io::{ControlFrameReader, classify_control_read_error};
use crate::transfer_io::{ControlWriteAbort, write_control_cancellable};
use crate::transfer_state::{TransferState, TransferView, WireTransferKey};
use crate::transfer_stream_recv_fin::cleanup_staged_async;
use crate::transfer_stream_recv_fin::handle_terminal_or_bad_recv_msg;
use dropsite_protocol::file_resume::FileResumeCommitment;
use dropsite_protocol::file_resume_wire::{
    FILE_RESUME_VERSION, FileResumeFrame, FileResumeMessage, FileResumeNegotiation, ResumeWireActor,
};
use dropsite_protocol::{
    ErrorCode, ReceiverTransferFsm, TransferCancelReason, TransferId, TransferMessage,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, ResumeProofFile, SingleFileResumeCheckpoint, TransferError,
    initialize_single_file_resume,
};
use dropsite_transport::IrohSendStream;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// The receiver's half of the initial resume negotiation. Reserve the stage
/// before persisting the commitment or acknowledging resume eligibility (D4).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn negotiate(
    shared: &Arc<RuntimeShared>,
    view: &mut TransferView,
    bao_root: [u8; 32],
    wire_key: WireTransferKey,
    fsm: &mut ReceiverTransferFsm,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    root: Arc<ConfinedReceiveRoot>,
    key: String,
) -> Result<Option<FileResumeCommitment>, TransferState> {
    let Some(commitment) = read_commitment(
        shared, view, bao_root, wire_key, fsm, send, ctrl_rx, cancel_rx,
    )
    .await?
    else {
        view.resume_fallback = Some("sender resume capacity reached".into());
        return Ok(None);
    };
    let fallback =
        match crate::resume_capacity::reserve(shared, root, key, view.peer_device_id).await {
            Ok(()) => return Ok(Some(commitment)),
            Err(TransferError::ResumeCapacityExhausted(_)) => "receiver resume capacity reached",
            Err(_) => {
                tracing::warn!("receiver resume capacity state unavailable");
                "receiver resume storage unavailable"
            }
        };
    let declined = TransferMessage::Resume(FileResumeFrame {
        version: FILE_RESUME_VERSION,
        message: FileResumeMessage::Declined { id: commitment.id },
    });
    let setup_timeout = shared.config.stream_setup_timeout;
    if let Err(abort) = write_control_cancellable(send, &declined, setup_timeout, cancel_rx).await {
        return Err(match abort {
            ControlWriteAbort::Cancelled(r) => TransferState::Cancelled {
                reason: format!("{r:?}"),
            },
            ControlWriteAbort::Error(e) => TransferState::Failed {
                reason: format!("send resume decline failed: {e}"),
            },
        });
    }
    view.resume_fallback = Some(fallback.into());
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn read_commitment(
    shared: &Arc<RuntimeShared>,
    view: &TransferView,
    bao_root: [u8; 32],
    wire_key: WireTransferKey,
    fsm: &mut ReceiverTransferFsm,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> Result<Option<FileResumeCommitment>, TransferState> {
    let tid: TransferId = wire_key.transfer_id;
    let setup_timeout = shared.config.stream_setup_timeout;
    let idle_timeout = shared.config.transfer_idle_timeout;
    let next = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            return Err(TransferState::Cancelled { reason: format!("{reason:?}") });
        }
        result = ctrl_rx.next_frame_with_timeout(idle_timeout) => result,
    };
    let commitment = match next {
        Ok(TransferMessage::Resume(FileResumeFrame {
            version: FILE_RESUME_VERSION,
            message: FileResumeMessage::Commit(commitment),
        })) => commitment,
        // The sender persisted nothing; continue without resume (D4).
        Ok(TransferMessage::Resume(FileResumeFrame {
            version: FILE_RESUME_VERSION,
            message: FileResumeMessage::Decline,
        })) => return Ok(None),
        Ok(other) => {
            return Err(handle_terminal_or_bad_recv_msg(
                fsm,
                &other,
                send,
                tid,
                setup_timeout,
                "AwaitingResumeCommit",
            )
            .await);
        }
        Err(error) => {
            return Err(classify_control_read_error(
                error,
                send,
                tid,
                setup_timeout,
                "AwaitingResumeCommit",
            )
            .await);
        }
    };
    if commitment.sender != view.peer_device_id
        || commitment.receiver != shared.identity.device_id()
        || commitment.file_name != view.file_name
        || commitment.total_bytes != view.total_bytes
        || commitment.bao_root != bao_root
    {
        send_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "resume commitment contradicts accepted transfer",
            setup_timeout,
        )
        .await;
        return Err(TransferState::Failed {
            reason: "resume commitment contradicts accepted transfer".into(),
        });
    }
    let mut negotiation = FileResumeNegotiation::initial(&commitment, &wire_key.session_h_id, tid);
    let frame = FileResumeFrame {
        version: FILE_RESUME_VERSION,
        message: FileResumeMessage::Commit(commitment.clone()),
    };
    if negotiation
        .observe(ResumeWireActor::Sender, &frame)
        .is_err()
    {
        send_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "invalid resume commitment",
            setup_timeout,
        )
        .await;
        return Err(TransferState::Failed {
            reason: "invalid resume commitment".into(),
        });
    }
    Ok(Some(commitment))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_commitment(
    shared: &Arc<RuntimeShared>,
    recv_root: Arc<dropsite_transfers::ConfinedReceiveRoot>,
    staged: dropsite_transfers::StagedTransfer,
    commitment: FileResumeCommitment,
    local_id: u64,
    tid: TransferId,
    send: &mut IrohSendStream,
) -> Result<
    (
        dropsite_transfers::StagedTransfer,
        (SingleFileResumeCheckpoint, ResumeProofFile),
    ),
    TransferState,
> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let generation = match shared.bound_generation(local_id).await {
        Some(generation) => generation,
        None => {
            cleanup_staged_async(shared, recv_root, staged).await;
            send_transfer_cancel(send, tid, TransferCancelReason::TrustRevoked, setup_timeout)
                .await;
            return Err(TransferState::Cancelled {
                reason: "resume trust generation unavailable".into(),
            });
        }
    };
    let accepted_at_unix = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(time) => time.as_secs(),
        Err(_) => {
            cleanup_staged_async(shared, recv_root, staged).await;
            return Err(TransferState::Failed {
                reason: "resume clock unavailable".into(),
            });
        }
    };
    let record = SingleFileResumeCheckpoint {
        staging_key: staged.staging_key.clone(),
        commitment,
        peer_trust_generation: generation,
        checkpointed_prefix: 0,
        accepted_at_unix,
    };
    let proof_permit = match shared.budgets.try_acquire_open_file() {
        Ok(permit) => permit,
        Err(_) => {
            cleanup_staged_async(shared, recv_root, staged).await;
            send_transfer_cancel(
                send,
                tid,
                TransferCancelReason::ResourceLimit,
                setup_timeout,
            )
            .await;
            return Err(TransferState::Cancelled {
                reason: "OpenFileLimit".into(),
            });
        }
    };
    let budgets = shared.budgets.clone();
    let result = tokio::task::spawn_blocking(move || {
        let proof = initialize_single_file_resume(&staged, &record, proof_permit, &budgets);
        (staged, record, proof)
    })
    .await;
    let Ok((staged, record, proof)) = result else {
        send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
        return Err(TransferState::Failed {
            reason: "resume checkpoint worker failed".into(),
        });
    };
    let proof = match proof {
        Ok(proof) => proof,
        Err(error) => {
            cleanup_staged_async(shared, recv_root, staged).await;
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                .await;
            return Err(TransferState::Failed {
                reason: format!("resume checkpoint setup failed: {error}"),
            });
        }
    };
    Ok((staged, (record, proof)))
}

pub(crate) async fn acknowledge_commitment(
    shared: &RuntimeShared,
    id: dropsite_protocol::file_resume::FileResumeId,
    send: &mut IrohSendStream,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> Result<(), ControlWriteAbort> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let committed = TransferMessage::Resume(FileResumeFrame {
        version: FILE_RESUME_VERSION,
        message: FileResumeMessage::Committed { id },
    });
    #[cfg(test)]
    if shared.config.reset_before_resume_ack {
        let _ = send.reset(4);
    }
    write_control_cancellable(send, &committed, setup_timeout, cancel_rx).await
}

/// Release setup state or keep a durable bilateral checkpoint after transport
/// interruption. An explicit cancellation or protocol failure must discard it.
pub(crate) async fn end_staged_setup(
    shared: &Arc<RuntimeShared>,
    root: Arc<dropsite_transfers::ConfinedReceiveRoot>,
    staged: dropsite_transfers::StagedTransfer,
    resume: Option<(SingleFileResumeCheckpoint, ResumeProofFile)>,
    reservation: dropsite_transfers::StagingSpacePermit,
    interrupted: bool,
) {
    if let Some((record, proof)) = resume {
        drop(proof);
        if interrupted {
            crate::resume_recovery::retain_interrupted(shared, root, staged, record, reservation)
                .await;
            return;
        }
    }
    cleanup_staged_async(shared, root, staged).await;
}

pub(crate) fn write_was_interrupted(abort: &ControlWriteAbort) -> bool {
    matches!(
        abort,
        ControlWriteAbort::Error(crate::CoreError::Transport(_) | crate::CoreError::TimedOut(_))
    )
}
