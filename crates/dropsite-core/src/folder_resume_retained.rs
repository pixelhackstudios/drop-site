use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use dropsite_identity::DeviceId;
use dropsite_transfers::{
    ConfinedReceiveRoot, DiscardFailure, FolderResumeReceiverRecord, ResourceBudgetManager,
    RetainedFolderResumeClaim, StagedFolderTransfer, StagingSpacePermit, TransferError,
    expected_outboard_bytes, folder_estimated_staging_bytes, folder_required_inodes,
    load_folder_resume_receiver,
};

use crate::engine::RuntimeShared;
use crate::resume_lifecycle::DiscardOutcome;
use crate::transfer_state::TransferState;

pub(crate) const PROOF_OVERHEAD_BYTES: u64 = 16 * 1024;
pub(crate) const PROOF_OVERHEAD_INODES: u64 = 6;

/// Keep both the original payload allocation and the additional one-file proof reservation.
pub(crate) struct InitialFolderResumeOwnership {
    pub record: Arc<FolderResumeReceiverRecord>,
    pub storage: Vec<StagingSpacePermit>,
}

pub(crate) async fn release(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    stage: StagedFolderTransfer,
    ownership: InitialFolderResumeOwnership,
    discard: bool,
) {
    let claim = RetainedFolderResumeClaim {
        record: Arc::unwrap_or_clone(ownership.record),
        staged: stage,
        storage: ownership.storage,
    };
    if discard {
        discard_claim(shared, root, claim).await;
    } else {
        shared
            .retained_folder_resumes
            .lock()
            .await
            .insert(claim.record.staging_key.clone(), claim);
    }
    crate::resume_commands::publish_resumable(shared).await;
}

pub(crate) async fn discard_claim(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    claim: RetainedFolderResumeClaim,
) -> DiscardOutcome {
    let key = claim.record.staging_key.clone();
    match tokio::task::spawn_blocking(move || claim.discard(&root)).await {
        Ok(Ok(())) => DiscardOutcome::Completed,
        Ok(Err(failure)) => {
            let message = failure.to_string();
            let outcome = if failure.record_remains() {
                DiscardOutcome::InvalidationFailed(message)
            } else {
                DiscardOutcome::CleanupPending(message)
            };
            crate::resume_lifecycle::keep_failure(shared, failure).await;
            outcome
        }
        Err(error) => {
            let message = format!("folder discard worker failed: {error}");
            crate::transfer_stream_recv_fin::record_staging_cleanup_error(
                shared,
                &key,
                message.clone(),
            )
            .await;
            DiscardOutcome::Uncertain(message)
        }
    }
}

pub(crate) async fn claim_on_startup(
    root: Arc<ConfinedReceiveRoot>,
    key: String,
    budgets: ResourceBudgetManager,
    local: DeviceId,
) -> Result<Option<RetainedFolderResumeClaim>, TransferError> {
    tokio::task::spawn_blocking(move || {
        let Some(staged) = root.claim_folder_resume_stage(&key, local, &budgets)? else {
            return Ok(None);
        };
        let (record, manifest, _catalog) =
            load_folder_resume_receiver(&staged, &budgets, &AtomicBool::new(false))?;
        let offer = &record.commitment.offer;
        let max_file = manifest
            .files()
            .iter()
            .map(|file| file.size)
            .max()
            .unwrap_or_default();
        let bytes = folder_estimated_staging_bytes(
            offer.total_bytes,
            offer.file_count,
            offer.dir_count,
            offer.manifest_bytes,
        )?
        .checked_add(expected_outboard_bytes(max_file).saturating_add(PROOF_OVERHEAD_BYTES))
        .ok_or_else(|| {
            TransferError::BudgetExceeded("folder resume staging byte overflow".into())
        })?;
        let inodes = folder_required_inodes(offer.file_count, offer.dir_count)?
            .checked_add(PROOF_OVERHEAD_INODES)
            .ok_or_else(|| {
                TransferError::BudgetExceeded("folder resume staging inode overflow".into())
            })?;
        // This reservation includes missing bytes and inodes. Charge it as
        // prospective space whenever a new transfer checks disk availability.
        let storage = budgets
            .try_restore_staging_reservation(bytes, inodes)?
            .activate();
        Ok(Some(RetainedFolderResumeClaim {
            record,
            staged,
            storage: vec![storage],
        }))
    })
    .await
    .map_err(|error| TransferError::Io(format!("folder resume claim worker failed: {error}")))?
}

pub(crate) async fn discard_ineligible(shared: &Arc<RuntimeShared>) {
    let candidates = shared
        .retained_folder_resumes
        .lock()
        .await
        .values()
        .map(|claim| claim.record.clone())
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return;
    }
    let Ok(Some(root)) = shared.get_or_open_receive_root().await else {
        return;
    };
    for record in candidates {
        let peer = record.commitment.sender;
        let expired =
            !crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix);
        let trust = shared
            .trust_blocking(move |trust| trust.trust_generation(&peer))
            .await;
        if expired || matches!(trust, Ok(current) if current != Some(record.peer_trust_generation))
        {
            let claim = shared
                .retained_folder_resumes
                .lock()
                .await
                .remove(&record.staging_key);
            if let Some(claim) = claim {
                discard_claim(shared, root.clone(), claim).await;
            }
        }
    }
}

/// Finalization takes the writer handle. Keep the reservation through its
/// recovery path, even if the caller cannot tell whether the rename occurred.
pub(crate) async fn settle_after_finalize(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    ownership: InitialFolderResumeOwnership,
    state: TransferState,
) -> TransferState {
    let key = ownership.record.staging_key.clone();
    let budgets = shared.budgets.clone();
    let receiver = shared.identity.device_id();
    let terminal = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        if !matches!(terminal, TransferState::Completed { .. })
            && let Ok(Some(staged)) = root.claim_folder_resume_stage(&key, receiver, &budgets)
        {
            let valid = load_folder_resume_receiver(&staged, &budgets, &AtomicBool::new(false))
                .is_ok_and(|(record, _, _)| record == *ownership.record);
            if valid {
                let claim = RetainedFolderResumeClaim {
                    record: Arc::unwrap_or_clone(ownership.record),
                    staged,
                    storage: ownership.storage,
                };
                if discard_after_finalize(&terminal) {
                    return claim.discard(&root).map(|()| None);
                }
                return Ok(Some(claim));
            }
        }
        DiscardFailure::recover_folder_finalization(
            &root,
            key,
            ownership.storage,
            receiver,
            budgets,
        )
        .map(|()| None)
    })
    .await;
    match result {
        Ok(Ok(Some(claim))) => {
            shared
                .retained_folder_resumes
                .lock()
                .await
                .insert(claim.record.staging_key.clone(), claim);
            crate::resume_commands::publish_resumable(shared).await;
            if let TransferState::FinalizedDurabilityUncertain { reason, .. } = state {
                return TransferState::Failed { reason };
            }
        }
        Ok(Ok(None)) => {}
        Ok(Err(failure)) => crate::resume_lifecycle::keep_failure(shared, failure).await,
        Err(error) => tracing::warn!(%error, "folder finalization ownership worker failed"),
    }
    state
}

fn discard_after_finalize(state: &TransferState) -> bool {
    matches!(
        state,
        TransferState::Cancelled { .. }
            | TransferState::Failed { .. }
            | TransferState::CompletionUncertain { .. }
    ) && crate::folder_resume_initial::discard_resume_on_terminal(state)
}

#[cfg(test)]
mod review_terminal_tests {
    use super::*;

    #[test]
    fn classified_failures_do_not_retain_finalization_claims() {
        assert!(discard_after_finalize(&TransferState::Failed {
            reason: "ProtocolViolation during repair: malformed frame".into(),
        }));
        assert!(!discard_after_finalize(&TransferState::Failed {
            reason: "connection lost".into(),
        }));
    }
}
