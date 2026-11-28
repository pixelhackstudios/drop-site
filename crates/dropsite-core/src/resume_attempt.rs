use std::sync::atomic::Ordering;

use dropsite_protocol::TransferId;
use dropsite_protocol::file_resume::FileResumeCommitment;
use dropsite_protocol::file_resume_wire::{
    FILE_RESUME_VERSION, FileResumeFrame, FileResumeMessage,
};

use crate::engine::RuntimeShared;
use crate::transfer_state::{
    TransferDirection, TransferKind, TransferState, TransferView, WireTransferKey,
};
use crate::wire::VerifiedPeerSession;

pub(crate) fn frame(message: FileResumeMessage) -> FileResumeFrame {
    FileResumeFrame {
        version: FILE_RESUME_VERSION,
        message,
    }
}

pub(crate) fn attempt_view(
    shared: &RuntimeShared,
    peer: &VerifiedPeerSession,
    attempt: TransferId,
    record: &FileResumeCommitment,
    direction: TransferDirection,
) -> (WireTransferKey, TransferView) {
    let key = WireTransferKey {
        peer_device_id: peer.remote_cert.device_id,
        session_h_id: peer.h_id,
        transfer_id: attempt,
    };
    let view = TransferView {
        local_id: shared
            .next_transfer_local_id
            .fetch_add(1, Ordering::Relaxed),
        transfer_id_hex: attempt.to_hex(),
        kind: TransferKind::SingleFile,
        direction,
        peer_device_id: key.peer_device_id,
        peer_label: peer.remote_cert.device_label.clone(),
        file_name: record.file_name.clone(),
        total_bytes: record.total_bytes,
        file_count: None,
        dir_count: None,
        manifest_bytes: None,
        manifest_bytes_transferred: 0,
        dirs_staged: 0,
        prep_entry_index: None,
        bytes_prepared: 0,
        bytes_transferred: 0,
        resume_payload_bytes: None,
        resume_stream_bytes: None,
        resume_id_hex: Some(crate::resume_commands::id_hex(record.id)),
        resume_fallback: None,
        entries_audited: 0,
        dirs_synced: 0,
        state: TransferState::Preparing,
        bao_root_hex: Some(hex::encode(record.bao_root)),
        durability: None,
    };
    (key, view)
}

/// Reset the idle deadline on payload activity. Setup frames have their own
/// deadlines, and a large active transfer must not expire on elapsed time alone.
pub(crate) async fn idle_deadline(
    progress: &std::sync::atomic::AtomicU64,
    timeout: std::time::Duration,
) -> crate::CoreError {
    let mut last = progress.load(Ordering::Relaxed);
    let mut deadline = tokio::time::Instant::now() + timeout;
    let sample = std::time::Duration::from_millis(50);
    loop {
        tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + sample)).await;
        let current = progress.load(Ordering::Relaxed);
        if current != last {
            last = current;
            deadline = tokio::time::Instant::now() + timeout;
        } else if tokio::time::Instant::now() >= deadline {
            return crate::CoreError::TimedOut("resume stream idle deadline".into());
        }
    }
}

/// Respect an authenticated terminal control frame while the data stream is active.
pub(crate) fn streaming_control_error(
    result: Result<dropsite_protocol::TransferMessage, crate::CoreError>,
    attempt: TransferId,
) -> crate::CoreError {
    use dropsite_protocol::TransferMessage;
    match result {
        Ok(TransferMessage::Cancel(frame)) if frame.transfer_id == attempt => {
            dropsite_transfers::TransferError::Cancelled.into()
        }
        Ok(TransferMessage::Error(frame)) if frame.transfer_id == Some(attempt) => {
            dropsite_protocol::ProtocolError::Violation(format!(
                "peer ended resume attempt: {:?}",
                frame.code
            ))
            .into()
        }
        Ok(_) => dropsite_protocol::ProtocolError::Violation(
            "unexpected resume streaming control frame".into(),
        )
        .into(),
        Err(error) => error,
    }
}

pub(crate) async fn remove_terminal_sender_record(
    shared: &RuntimeShared,
    commitment: Option<&FileResumeCommitment>,
    state: &TransferState,
) {
    if !crate::resume_commands::ends_sender_eligibility(state) {
        return;
    }
    let (Some(commitment), Some(profile)) = (commitment, shared.config.resume_state_dir.clone())
    else {
        return;
    };
    let id = commitment.id;
    let result = tokio::task::spawn_blocking(move || {
        dropsite_transfers::SenderResumeStore::open(&profile)?.remove(id)
    })
    .await;
    if !matches!(result, Ok(Ok(()))) {
        tracing::warn!("could not remove terminal sender resume record");
    }
}
