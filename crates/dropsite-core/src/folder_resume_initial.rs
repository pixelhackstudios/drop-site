//! Initial folder commitment exchange. The data rendezvous is opened by the
//! receiver after preparation and before acknowledging the durable commitment.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dropsite_protocol::folder_resume::{
    FOLDER_RESUME_ROOT_BYTES, FolderResumeCatalogChunk, FolderResumeCommitment, FolderResumeFrame,
    FolderResumeId, FolderResumeMessage, MAX_FOLDER_CATALOG_CHUNK_BYTES,
};
use dropsite_protocol::{FolderMessage, FolderOffer, TransferCancelReason};
use dropsite_transfers::{
    FolderResumeCatalog, ManifestMemoryPermit, ScannedFolderPlan, SenderFolderResumeRecord,
    SenderResumeStore, TransferError,
};
use rand::{RngCore, rngs::OsRng};
use tokio::sync::watch;

use crate::engine::RuntimeShared;
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, check_folder_auth_or_cancel,
    classify_folder_read_error, send_folder_cancel,
};
use crate::folder_wire::encode_frame_scratch_bytes;
use crate::transfer_io::ControlWriteAbort;
use crate::transfer_state::{TransferState, TransferView, WireTransferKey};

pub(crate) struct InitialFolderResumeIo<'a> {
    pub shared: &'a Arc<RuntimeShared>,
    pub key: WireTransferKey,
    pub send: &'a mut FolderControlFrameWriter,
    pub recv: &'a mut FolderControlFrameReader,
    pub cancel: &'a mut watch::Receiver<Option<TransferCancelReason>>,
}

impl InitialFolderResumeIo<'_> {
    pub async fn write(&mut self, message: FolderResumeMessage) -> Result<(), TransferState> {
        let frame = FolderResumeFrame::new(self.key.transfer_id, message);
        self.send
            .write_cbor_cancellable(
                &FolderMessage::Resume(frame),
                self.shared.config.stream_setup_timeout,
                self.cancel,
            )
            .await
            .map_err(|error| match error {
                ControlWriteAbort::Cancelled(reason) => cancelled(reason),
                ControlWriteAbort::Error(error) => TransferState::Failed {
                    reason: format!("folder resume control write failed: {error}"),
                },
            })
    }

    pub(crate) async fn read(
        &mut self,
        wait: Duration,
    ) -> Result<(FolderResumeFrame, ManifestMemoryPermit), TransferState> {
        let timeout = self.shared.config.stream_setup_timeout;
        let tid = self.key.transfer_id;
        let result = tokio::select! {
            biased;
            Ok(()) = self.cancel.changed() => {
                let reason = self.cancel.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                return Err(self.abort(reason).await);
            }
            frame = self.recv.next_frame_with_timeout(wait) => frame,
        };
        match result {
            Ok(frame) => match frame.msg {
                FolderMessage::Resume(message) if message.validate_attempt(tid).is_ok() => {
                    Ok((message, frame._permit))
                }
                FolderMessage::Cancel(cancel) if cancel.transfer_id == tid => {
                    Err(cancelled(cancel.reason))
                }
                _ => Err(self.abort(TransferCancelReason::ProtocolError).await),
            },
            Err(error) => {
                Err(
                    classify_folder_read_error(error, self.send, tid, timeout, "folder resume")
                        .await,
                )
            }
        }
    }

    pub(crate) async fn abort(&mut self, reason: TransferCancelReason) -> TransferState {
        send_folder_cancel(
            self.send,
            self.key.transfer_id,
            reason,
            self.shared.config.stream_setup_timeout,
        )
        .await;
        cancelled(reason)
    }

    pub(crate) async fn check_trust(&mut self, view: &TransferView) -> Result<(), TransferState> {
        if let Some(term) = check_folder_auth_or_cancel(
            self.shared,
            view.local_id,
            self.key.peer_device_id,
            self.send,
            self.key.transfer_id,
            self.shared.config.stream_setup_timeout,
        )
        .await
        {
            return Err(term);
        }
        Ok(())
    }

    pub(crate) async fn abort_preparation(&mut self, error: TransferError) -> TransferState {
        let reason = match error {
            TransferError::SourceMutated(_) => TransferCancelReason::SourceMutated,
            TransferError::IntegrityMismatch(_) => TransferCancelReason::IntegrityFailed,
            TransferError::Protocol(_) => TransferCancelReason::ProtocolError,
            TransferError::BudgetExceeded(_) => TransferCancelReason::ResourceLimit,
            _ => TransferCancelReason::StorageError,
        };
        self.abort(reason).await
    }
}

pub(crate) struct InitialSenderResume {
    pub catalog: FolderResumeCatalog,
    pub record: SenderFolderResumeRecord,
    store: Arc<SenderResumeStore>,
}

impl InitialSenderResume {
    pub fn cleanup_handle(&self) -> (Arc<SenderResumeStore>, FolderResumeId) {
        (self.store.clone(), self.record.commitment.id)
    }
}

pub(crate) async fn remove_sender_record((store, id): (Arc<SenderResumeStore>, FolderResumeId)) {
    let _ = tokio::task::spawn_blocking(move || {
        if store.remove_folder(id).is_err() {
            tracing::warn!("failed to remove folder sender resume record");
        }
    })
    .await;
}

pub(crate) fn discard_resume_on_terminal(state: &TransferState) -> bool {
    match state {
        TransferState::Completed { .. } | TransferState::FinalizedDurabilityUncertain { .. } => {
            true
        }
        TransferState::Cancelled { reason }
        | TransferState::Failed { reason }
        | TransferState::CompletionUncertain { reason } => [
            "UserCancelled",
            "SourceMutated",
            "IntegrityFailed",
            "IntegrityMismatch",
            "CommitmentMismatch",
            "ProtocolError",
            "ProtocolViolation",
            "InvalidStateTransition",
            "TrustRevoked",
        ]
        .iter()
        .any(|prefix| {
            reason == prefix
                || reason
                    .strip_prefix(prefix)
                    .is_some_and(|s| s.starts_with(':') || s.starts_with(' '))
        }),
        _ => false,
    }
}

fn cancelled(reason: TransferCancelReason) -> TransferState {
    TransferState::Cancelled {
        reason: format!("{reason:?}"),
    }
}

pub(super) fn now() -> Result<u64, TransferError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| TransferError::Io("folder resume clock unavailable".into()))
}

pub(crate) fn preparation_timeout(offer: &FolderOffer) -> Duration {
    let data_secs = offer.total_bytes.div_ceil(4 * 1024 * 1024);
    let entry_secs = offer
        .file_count
        .saturating_add(offer.dir_count)
        .div_ceil(250);
    Duration::from_secs(data_secs.saturating_add(entry_secs).clamp(30, 3600))
}

pub(crate) async fn prepare_sender(
    io: &mut InitialFolderResumeIo<'_>,
    view: &TransferView,
    offer: FolderOffer,
    plan: Arc<ScannedFolderPlan>,
) -> Result<Option<InitialSenderResume>, TransferState> {
    let (Some(profile), Some(generation)) = (
        io.shared.config.resume_state_dir.clone(),
        io.shared.bound_generation(view.local_id).await,
    ) else {
        return decline(io).await;
    };
    let wait = preparation_timeout(&offer);

    let budgets = io.shared.budgets.clone();
    let free_space = io.shared.free_space.clone();
    let receive_dir = io.shared.config.receive_dir.clone();
    let sender = io.shared.identity.device_id();
    let receiver = io.key.peer_device_id;
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = cancel.clone();
    let mut task = tokio::task::spawn_blocking(move || {
        let accepted_at_unix = now()?;
        let source_path = plan.persistent_resume_path(&budgets)?;
        let (catalog, source_identity_digest) = FolderResumeCatalog::prepare_sender(
            &plan,
            &budgets,
            free_space.as_ref(),
            receive_dir.as_deref(),
            &cancel_worker,
        )?;
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let record = SenderFolderResumeRecord {
            commitment: FolderResumeCommitment {
                id: FolderResumeId(id),
                sender,
                receiver,
                offer,
                tree_root: catalog.tree_root(),
            },
            receiver_trust_generation: generation,
            source_path,
            source_identity_digest,
            accepted_at_unix,
        };
        Ok::<_, TransferError>(InitialSenderResume {
            catalog,
            record,
            store: Arc::new(SenderResumeStore::open(&profile)?),
        })
    });

    let prepared = tokio::select! {
        biased;
        Ok(()) = io.cancel.changed() => None,
        result = tokio::time::timeout(wait, &mut task) => result.ok(),
    };
    let prepared = match prepared {
        Some(Ok(Ok(ready))) => ready,
        Some(Ok(Err(TransferError::UnsupportedPlatform(_) | TransferError::BudgetExceeded(_)))) => {
            return decline(io).await;
        }
        Some(Ok(Err(error))) => return Err(io.abort_preparation(error).await),
        Some(Err(_)) => return Err(io.abort(TransferCancelReason::StorageError).await),
        None => {
            cancel.store(true, Ordering::Relaxed);
            let reason = io.cancel.borrow().unwrap_or(TransferCancelReason::TimedOut);
            let term = io.abort(reason).await;
            let _ = task.await;
            return Err(term);
        }
    };
    io.check_trust(view).await?;
    let record = prepared.record.clone();
    let store = prepared.store.clone();
    let create = tokio::task::spawn_blocking(move || store.create_folder(&record)).await;
    match create {
        Ok(Ok(())) => {}
        Ok(Err(TransferError::ResumeCapacityExhausted(_))) => {
            return decline(io).await;
        }
        Ok(Err(error)) => return Err(io.abort_preparation(error).await),
        Err(_) => return Err(io.abort(TransferCancelReason::StorageError).await),
    }
    let handle = prepared.cleanup_handle();
    let result = exchange_sender(io, view, prepared).await;
    let discard = match &result {
        Ok(None) => true,
        Ok(Some(_)) => false,
        Err(term) => discard_resume_on_terminal(term),
    };
    if discard {
        remove_sender_record(handle).await;
    }
    result
}

async fn exchange_sender(
    io: &mut InitialFolderResumeIo<'_>,
    view: &TransferView,
    mut prepared: InitialSenderResume,
) -> Result<Option<InitialSenderResume>, TransferState> {
    io.check_trust(view).await?;
    io.write(FolderResumeMessage::Prepare(
        prepared.record.commitment.clone(),
    ))
    .await?;
    let idle = io.shared.config.transfer_idle_timeout;
    let (ready, _permit) = io.read(idle).await?;
    match ready.message {
        FolderResumeMessage::CatalogReady { id } if id == prepared.record.commitment.id => {}
        FolderResumeMessage::Decline => return Ok(None),
        _ => return Err(io.abort(TransferCancelReason::ProtocolError).await),
    }
    let file_count = prepared.record.commitment.offer.file_count;
    for first_index in (0..file_count).step_by(ROOTS_PER_CHUNK) {
        let count = (file_count - first_index).min(ROOTS_PER_CHUNK as u64) as usize;
        let Ok(_scratch) =
            io.shared
                .budgets
                .try_reserve_manifest_memory(encode_frame_scratch_bytes(
                    count * FOLDER_RESUME_ROOT_BYTES,
                ))
        else {
            return Err(io.abort(TransferCancelReason::ResourceLimit).await);
        };
        let mut catalog = prepared.catalog;
        let worker = tokio::task::spawn_blocking(move || {
            let mut roots = vec![[0; FOLDER_RESUME_ROOT_BYTES]; count];
            catalog.read_roots(first_index, &mut roots)?;
            let bytes = roots.into_flattened();
            Ok::<_, TransferError>((catalog, bytes))
        });
        let (catalog, roots) = match worker.await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => return Err(io.abort_preparation(error).await),
            Err(_) => return Err(io.abort(TransferCancelReason::StorageError).await),
        };
        prepared.catalog = catalog;
        io.write(FolderResumeMessage::Catalog(FolderResumeCatalogChunk {
            id: prepared.record.commitment.id,
            first_index,
            roots,
        }))
        .await?;
    }
    let (ack, _) = io.read(idle).await?;
    if ack
        .verify_committed(
            &prepared.record.commitment,
            &io.key.session_h_id,
            io.key.transfer_id,
        )
        .is_err()
    {
        return Err(io.abort(TransferCancelReason::ProtocolError).await);
    }
    io.check_trust(view).await?;
    Ok(Some(prepared))
}

const ROOTS_PER_CHUNK: usize = MAX_FOLDER_CATALOG_CHUNK_BYTES / FOLDER_RESUME_ROOT_BYTES;

async fn decline(
    io: &mut InitialFolderResumeIo<'_>,
) -> Result<Option<InitialSenderResume>, TransferState> {
    io.write(FolderResumeMessage::Decline).await?;
    let (reply, _) = io.read(io.shared.config.transfer_idle_timeout).await?;
    match reply.message {
        FolderResumeMessage::Decline => Ok(None),
        _ => Err(io.abort(TransferCancelReason::ProtocolError).await),
    }
}

#[cfg(test)]
mod review_classification_tests {
    use super::*;

    #[test]
    fn remote_security_errors_and_finalizing_revocation_discard() {
        for reason in [
            "IntegrityMismatch: bad proof",
            "InvalidStateTransition: bad frame",
            "CommitmentMismatch: changed commitment",
        ] {
            assert!(
                discard_resume_on_terminal(&TransferState::Failed {
                    reason: reason.into()
                }),
                "{reason}"
            );
        }
        assert!(discard_resume_on_terminal(
            &TransferState::CompletionUncertain {
                reason: "TrustRevoked: local cancel after folder data FIN; remote state uncertain"
                    .into(),
            }
        ));
        assert!(!discard_resume_on_terminal(
            &TransferState::CompletionUncertain {
                reason: "timed out after folder data FIN before FolderComplete".into(),
            }
        ));
    }
}
