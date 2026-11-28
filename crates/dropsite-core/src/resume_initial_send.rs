use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_protocol::file_resume::{FileResumeCommitment, FileResumeId};
use dropsite_protocol::{TransferCancelReason, TransferId};
use dropsite_transfers::{SenderResumeRecord, SenderResumeStore, TransferError};
use dropsite_transport::IrohSendStream;
use rand::{RngCore, rngs::OsRng};

use crate::engine::RuntimeShared;
use crate::transfer_outbound_active::send_cancel;
use crate::transfer_state::{TransferState, TransferView};

pub(crate) async fn persist_commitment(
    shared: &RuntimeShared,
    source_path: &Path,
    view: &TransferView,
    root: [u8; 32],
    tid: TransferId,
    send: &mut IrohSendStream,
) -> Result<FileResumeCommitment, TransferState> {
    let setup_timeout = shared.config.stream_setup_timeout;
    let Some(profile) = shared.config.resume_state_dir.clone() else {
        send_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
        return Err(TransferState::Failed {
            reason: "resume profile state directory missing".into(),
        });
    };
    let generation = match shared.trust.trust_generation(&view.peer_device_id) {
        Ok(Some(generation)) => generation,
        _ => {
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
                Ok(()) => return Ok(commitment),
                Err(TransferError::DuplicateResumeId) => continue,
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
