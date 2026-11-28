use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_protocol::file_resume_wire::{
    FILE_RESUME_VERSION, FileResumeFrame, FileResumeMessage,
};
use dropsite_protocol::{SenderTransferFsm, TransferCancelReason, TransferId, TransferMessage};
use dropsite_transfers::{SenderResumeRecord, SenderResumeStore, TransferError};
use dropsite_transport::IrohSendStream;
use rand::{RngCore, rngs::OsRng};
use tokio::sync::watch;

use crate::engine::RuntimeShared;
use crate::transfer_io::{
    ControlFrameReader, ControlWriteAbort, classify_control_read_error, write_control_cancellable,
};
use crate::transfer_outbound_active::{handle_unexpected_or_terminal_sender_msg, send_cancel};
use crate::transfer_state::{TransferState, TransferView};

/// Persist the sender record before `Commit` is sent. `Ok(None)` means the
/// sender's resume retention limit is reached: nothing was persisted and the
/// transfer continues without resume after a `Decline` (D4).
pub(crate) async fn persist_commitment(
    shared: &RuntimeShared,
    source_path: &Path,
    view: &TransferView,
    root: [u8; 32],
    tid: TransferId,
    send: &mut IrohSendStream,
) -> Result<Option<FileResumeCommitment>, TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let Some(profile) = shared.config.resume_state_dir.clone() else {
        send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
        return Err(TransferState::Failed {
            reason: "resume profile state directory missing".into(),
        });
    };
    let generation = match shared.bound_generation(view.local_id).await {
        Some(generation) => generation,
        None => {
            send_cancel(send, tid, TransferCancelReason::TrustRevoked, setup_timeout).await;
            return Err(TransferState::Cancelled {
                reason: "resume trust generation unavailable".into(),
            });
        }
    };
    let source = source_path.to_path_buf();
    let file_name = view.file_name.clone();
    let sender = shared.identity.device_id();
    let receiver = view.peer_device_id;
    let total_bytes = view.total_bytes;
    let result = tokio::task::spawn_blocking(move || {
        let source_path = std::fs::canonicalize(&source)
            .map_err(|e| TransferError::Io(format!("resolve resume source path failed: {e}")))?;
        let store = SenderResumeStore::open(&profile)?;
        let accepted_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| TransferError::Io(format!("read resume clock failed: {e}")))?
            .as_secs();
        for _ in 0..4 {
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            let commitment = FileResumeCommitment {
                id: FileResumeId(id),
                sender,
                receiver,
                file_name: file_name.clone(),
                total_bytes,
                bao_root: root,
            };
            let record = SenderResumeRecord {
                commitment: commitment.clone(),
                receiver_trust_generation: generation,
                source_path: source_path.clone(),
                accepted_at_unix,
            };
            match store.create(&record) {
                Ok(()) => return Ok(Some(commitment)),
                Err(TransferError::DuplicateResumeId) => continue,
                Err(TransferError::ResumeCapacityExhausted(_)) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        Err(TransferError::DuplicateResumeId)
    })
    .await;
    match result {
        Ok(Ok(commitment)) => Ok(commitment),
        Ok(Err(error)) => {
            send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            Err(TransferState::Failed {
                reason: format!("persist sender resume record failed: {error}"),
            })
        }
        Err(error) => {
            send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            Err(TransferState::Failed {
                reason: format!("sender resume worker failed: {error}"),
            })
        }
    }
}

/// Remove the sender record after the receiver declined before committing.
/// A failure leaves a record no receiver honors; it stays bounded by the
/// retention limits and is reconciled at expiry.
pub(crate) async fn remove_declined(shared: &RuntimeShared, id: FileResumeId) {
    let Some(profile) = shared.config.resume_state_dir.clone() else {
        return;
    };
    let removed =
        tokio::task::spawn_blocking(move || SenderResumeStore::open(&profile)?.remove(id)).await;
    if !matches!(removed, Ok(Ok(()))) {
        tracing::warn!("declined sender resume record could not be removed");
    }
}

/// The sender's half of the initial resume negotiation, after `Ready`: send
/// `Commit`, or `Decline` when no record was persisted, then await the
/// receiver's `Committed` or `Declined`. A receiver decline removes the
/// sender record before any payload moves (D4).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_commitment(
    shared: &RuntimeShared,
    commitment: &mut Option<FileResumeCommitment>,
    view: &mut TransferView,
    fsm: &mut SenderTransferFsm,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    tid: TransferId,
) -> Result<(), TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let message = match commitment {
        Some(commitment) => FileResumeMessage::Commit(commitment.clone()),
        None => {
            view.resume_fallback = Some("sender resume capacity reached".into());
            FileResumeMessage::Decline
        }
    };
    let frame = TransferMessage::Resume(FileResumeFrame {
        version: FILE_RESUME_VERSION,
        message,
    });
    #[cfg(test)]
    if shared.config.reset_before_resume_commit && commitment.is_some() {
        let _ = send.reset(4);
        return Err(TransferState::Failed {
            reason: "injected reset before resume commitment".into(),
        });
    }
    if let Err(abort) = write_control_cancellable(send, &frame, setup_timeout, cancel_rx).await {
        return Err(match abort {
            ControlWriteAbort::Cancelled(reason) => TransferState::Cancelled {
                reason: format!("{reason:?}"),
            },
            ControlWriteAbort::Error(error) => TransferState::Failed {
                reason: format!("send resume commitment failed: {error}"),
            },
        });
    }
    let Some(expected) = commitment.as_ref().map(|commitment| commitment.id) else {
        return Ok(());
    };
    let phase = "AwaitingResumeCommitted";
    match ctrl_rx
        .next_frame_with_timeout(shared.config.transfer_idle_timeout)
        .await
    {
        Ok(TransferMessage::Resume(FileResumeFrame {
            version: FILE_RESUME_VERSION,
            message: FileResumeMessage::Committed { id },
        })) if id == expected => Ok(()),
        Ok(TransferMessage::Resume(FileResumeFrame {
            version: FILE_RESUME_VERSION,
            message: FileResumeMessage::Declined { id },
        })) if id == expected => {
            remove_declined(shared, id).await;
            *commitment = None;
            view.resume_fallback = Some("receiver resume capacity reached".into());
            Ok(())
        }
        Ok(other) => Err(handle_unexpected_or_terminal_sender_msg(
            fsm,
            &other,
            send,
            tid,
            setup_timeout,
            phase,
        )
        .await),
        Err(error) => {
            Err(classify_control_read_error(error, send, tid, setup_timeout, phase).await)
        }
    }
}
