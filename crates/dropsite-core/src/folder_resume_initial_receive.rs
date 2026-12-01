use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dropsite_protocol::folder_resume::{
    FOLDER_RESUME_ROOT_BYTES, FolderResumeCatalogChunk, FolderResumeMessage,
};
use dropsite_protocol::{FolderOffer, TransferCancelReason};
use dropsite_transfers::{
    BudgetedFolderManifest, ConfinedReceiveRoot, DurabilityLevel, FolderResumeCatalog,
    FolderResumeReceiverPreparation, FolderResumeReceiverRecord, ManifestMemoryPermit,
    StagedFolderTransfer, StagingSpacePermit, TransferError, expected_outboard_bytes,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::folder_resume_initial::{InitialFolderResumeIo, now, preparation_timeout};
use crate::folder_resume_retained::{PROOF_OVERHEAD_BYTES, PROOF_OVERHEAD_INODES};
use crate::transfer_state::{TransferState, TransferView};

pub(crate) struct InitialReceiverResume {
    pub catalog: FolderResumeCatalog,
    pub record: Arc<FolderResumeReceiverRecord>,
    pub durability: DurabilityLevel,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_receiver(
    io: &mut InitialFolderResumeIo<'_>,
    view: &TransferView,
    accepted_offer: &FolderOffer,
    root: Arc<ConfinedReceiveRoot>,
    staged: Arc<StagedFolderTransfer>,
    manifest: Arc<BudgetedFolderManifest>,
    storage: (u64, Option<u64>, bool),
) -> Result<
    (
        Option<(InitialReceiverResume, StagingSpacePermit)>,
        Option<FolderResumeMessage>,
    ),
    TransferState,
> {
    let (frame, _) = io.read(preparation_timeout(accepted_offer)).await?;
    let commitment = match frame.message {
        FolderResumeMessage::Decline => return Ok((None, Some(FolderResumeMessage::Decline))),
        FolderResumeMessage::Prepare(commitment) => commitment,
        _ => return Err(io.abort(TransferCancelReason::ProtocolError).await),
    };
    if commitment
        .validate_initial_for(
            accepted_offer,
            io.key.peer_device_id,
            io.shared.identity.device_id(),
        )
        .is_err()
    {
        return Err(io.abort(TransferCancelReason::ProtocolError).await);
    }
    let Some(generation) = io.shared.bound_generation(view.local_id).await else {
        return Ok((None, Some(FolderResumeMessage::Decline)));
    };
    io.check_trust(view).await?;
    let max_file = manifest
        .files()
        .iter()
        .map(|file| file.size)
        .max()
        .unwrap_or_default();
    let (avail, avail_inodes, share_fs) = storage;
    let Ok(space) = io.shared.budgets.try_reserve_staging_and_inodes(
        expected_outboard_bytes(max_file).saturating_add(PROOF_OVERHEAD_BYTES),
        PROOF_OVERHEAD_INODES,
        avail,
        avail_inodes,
        share_fs,
    ) else {
        return Ok((None, Some(FolderResumeMessage::Decline)));
    };
    if io.shared.config.resume_state_dir.is_none() {
        return Ok((None, Some(FolderResumeMessage::Decline)));
    }
    match crate::resume_capacity::reserve(
        io.shared,
        root,
        staged.staging_key.clone(),
        io.key.peer_device_id,
    )
    .await
    {
        Ok(()) => {}
        Err(TransferError::ResumeCapacityExhausted(_)) => {
            return Ok((None, Some(FolderResumeMessage::Decline)));
        }
        Err(error) => return Err(io.abort_preparation(error).await),
    }

    let budgets = io.shared.budgets.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = cancel.clone();
    let (tx, mut rx) = mpsc::channel::<(FolderResumeCatalogChunk, ManifestMemoryPermit)>(1);
    let (ready_tx, ready_rx) = oneshot::channel();
    let (commit_tx, commit_rx) = oneshot::channel();
    let count = commitment.offer.file_count;
    let id = commitment.id;
    #[cfg(test)]
    let mut after_first_chunk = io.shared.config.after_first_folder_catalog_chunk.clone();
    let task = tokio::task::spawn_blocking(move || {
        let mut writer = FolderResumeReceiverPreparation::begin(
            &staged,
            &manifest,
            commitment,
            generation,
            now()?,
            &budgets,
        )?;
        ready_tx.send(()).map_err(|_| TransferError::Cancelled)?;
        while let Some((chunk, _permit)) = rx.blocking_recv() {
            writer.append(&chunk)?;
            #[cfg(test)]
            if let Some(hook) = after_first_chunk.take() {
                hook();
            }
        }
        commit_rx
            .blocking_recv()
            .map_err(|_| TransferError::Cancelled)?;
        writer.commit_for_payload(&cancel_worker)
    });
    let deadline = Instant::now() + preparation_timeout(accepted_offer);
    let idle = io.shared.config.transfer_idle_timeout;
    let exchange = async {
        match tokio::time::timeout_at(deadline, ready_rx).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Ok(false),
            Err(_) => return Err(io.abort(TransferCancelReason::TimedOut).await),
        }
        io.write(FolderResumeMessage::CatalogReady { id }).await?;
        let mut received = 0;
        while received < count {
            let wait = idle.min(deadline.saturating_duration_since(Instant::now()));
            let (frame, permit) = io.read(wait).await?;
            let FolderResumeMessage::Catalog(chunk) = frame.message else {
                return Err(io.abort(TransferCancelReason::ProtocolError).await);
            };
            let next = received + (chunk.roots.len() / FOLDER_RESUME_ROOT_BYTES) as u64;
            if chunk.id != id || chunk.first_index != received || next > count {
                return Err(io.abort(TransferCancelReason::ProtocolError).await);
            }
            match tokio::time::timeout_at(deadline, tx.send((chunk, permit))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Ok(false),
                Err(_) => return Err(io.abort(TransferCancelReason::TimedOut).await),
            }
            received = next;
        }
        Ok(true)
    }
    .await;
    drop(tx);
    if matches!(exchange, Ok(true)) {
        let _ = commit_tx.send(());
    } else {
        cancel.store(true, Ordering::Relaxed);
        drop(commit_tx);
    }
    let mut task = task;
    let result = tokio::select! {
        biased;
        Ok(()) = io.cancel.changed() => None,
        done = tokio::time::timeout_at(deadline, &mut task) => done.ok(),
    };
    let committed = match result {
        Some(result) => result,
        None => {
            cancel.store(true, Ordering::Relaxed);
            let reason = io.cancel.borrow().unwrap_or(TransferCancelReason::TimedOut);
            let state = io.abort(reason).await;
            let _ = task.await;
            return Err(state);
        }
    };
    exchange?;
    let (record, catalog, durability) = match committed {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => return Err(io.abort_preparation(error).await),
        Err(_) => return Err(io.abort(TransferCancelReason::StorageError).await),
    };
    io.check_trust(view).await?;
    let ack = match record
        .commitment
        .committed_frame(&io.key.session_h_id, io.key.transfer_id)
    {
        Ok(ack) => ack.message,
        Err(_) => return Err(io.abort(TransferCancelReason::ProtocolError).await),
    };
    Ok((
        Some((
            InitialReceiverResume {
                catalog,
                record: Arc::new(record),
                durability,
            },
            space,
        )),
        Some(ack),
    ))
}
