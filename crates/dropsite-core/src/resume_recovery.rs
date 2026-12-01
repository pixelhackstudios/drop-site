use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_identity::{DeviceId, TrustStore};
use dropsite_transfers::{
    ConfinedReceiveRoot, ResourceBudgetManager, RetainedResumeClaim,
    claim_retained_single_file_resume, retained_resume_receiver,
};

use crate::CoreError;

const RETENTION_SECS: u64 = 24 * 60 * 60;

pub(crate) enum StartupClaim {
    Retained,
    /// Owned by another local identity sharing the receive directory. Left
    /// untouched: no lock is kept, nothing is charged, nothing is deleted.
    Foreign,
    /// Deleted under lock. A failure stays charged for Core to retry.
    Discarded(Option<dropsite_transfers::DiscardFailure>),
}

/// Restore the sole Core owner for a durable receiver record before opening
/// the listener. Records naming another receiver are never claimed or deleted
/// (P1-16). This identity's invalid, expired, or excess records are deleted
/// under lock.
pub(crate) async fn claim_on_startup(
    root: Arc<ConfinedReceiveRoot>,
    key: String,
    budgets: ResourceBudgetManager,
    trust: Arc<dyn TrustStore>,
    local: DeviceId,
    config: &crate::CoreConfig,
    owned: &mut BTreeMap<String, RetainedResumeClaim>,
) -> Result<StartupClaim, CoreError> {
    let root_for_worker = root.clone();
    let worker_budgets = budgets.clone();
    let claim = tokio::task::spawn_blocking(move || {
        // Identify the owner before taking the liveness lock, so a profile
        // starting beside a foreign stage never blocks its owner's claim.
        if retained_resume_receiver(&root_for_worker, &key, &worker_budgets)? != local {
            return Ok(None);
        }
        claim_retained_single_file_resume(&root_for_worker, &key, &worker_budgets).map(Some)
    })
    .await
    .map_err(|e| {
        CoreError::Transfer(dropsite_transfers::TransferError::Io(format!(
            "resume claim worker failed: {e}"
        )))
    })??;
    let Some(claim) = claim else {
        return Ok(StartupClaim::Foreign);
    };
    if claim.record.commitment.receiver != local {
        // Ownership is fixed for a stage's lifetime; release without deleting.
        return Ok(StartupClaim::Foreign);
    }
    let record = &claim.record;
    let peer = record.commitment.sender;
    let generation = record.peer_trust_generation;
    let checked_trust = tokio::task::spawn_blocking(move || trust.trust_generation(&peer))
        .await
        .map_err(|e| {
            CoreError::Transfer(dropsite_transfers::TransferError::Io(format!(
                "resume trust worker failed: {e}"
            )))
        })??;
    let eligible = checked_trust == Some(generation)
        && within_expiry(config, record.accepted_at_unix)
        && can_retain(owned, &claim);
    let capacity = if eligible && let Some(profile) = config.resume_state_dir.clone() {
        match crate::resume_capacity::reserve_in_profile(
            profile,
            root.clone(),
            record.staging_key.clone(),
            peer,
            budgets,
        )
        .await
        {
            Ok(()) => true,
            Err(dropsite_transfers::TransferError::ResumeCapacityExhausted(_)) => false,
            Err(error) => return Err(error.into()),
        }
    } else {
        eligible
    };
    if capacity {
        owned.insert(record.staging_key.clone(), claim);
        Ok(StartupClaim::Retained)
    } else {
        use crate::resume_lifecycle::DiscardResult;
        match crate::resume_lifecycle::discard_blocking(root, claim).await {
            DiscardResult::Done => Ok(StartupClaim::Discarded(None)),
            DiscardResult::Failed(failure) => Ok(StartupClaim::Discarded(Some(failure))),
            DiscardResult::WorkerLost(message) => Err(CoreError::Transfer(
                dropsite_transfers::TransferError::Io(message),
            )),
        }
    }
}

/// Transfer the locked stage into the dormant registry without releasing its
/// reservation. Reload after the I/O tracker drains because a cancelled await
/// can race a checkpoint worker that has already committed its batch.
pub(crate) async fn retain_interrupted(
    shared: &Arc<crate::engine::RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    staged: dropsite_transfers::StagedTransfer,
    expected: dropsite_transfers::SingleFileResumeCheckpoint,
    storage: dropsite_transfers::StagingSpacePermit,
) {
    let budgets = shared.budgets.clone();
    let trust = shared.trust.clone();
    let peer = expected.commitment.sender;
    let generation = expected.peer_trust_generation;
    let key = expected.staging_key.clone();
    let cleanup_root = root.clone();
    let config = shared.config.clone();
    let result = tokio::task::spawn_blocking(move || {
        let record =
            dropsite_transfers::load_single_file_resume_checkpoint(&staged.transfer_dir, &budgets);
        let permitted = trust.trust_generation(&peer).ok().flatten() == Some(generation);
        if let Ok(record) = record
            && permitted
            && record.staging_key == expected.staging_key
            && record.commitment == expected.commitment
            && record.peer_trust_generation == generation
            && record.accepted_at_unix == expected.accepted_at_unix
            && within_expiry(&config, record.accepted_at_unix)
            && let Ok(dir_permit) = budgets.try_acquire_open_file()
        {
            return Ok(Some(RetainedResumeClaim::retain_live(
                staged, record, dir_permit, storage,
            )));
        }
        staged.cleanup(&cleanup_root)?;
        Ok::<_, dropsite_transfers::TransferError>(None)
    })
    .await;
    let claim = match result {
        Ok(Ok(Some(claim))) => claim,
        Ok(Ok(None)) => return,
        Ok(Err(err)) => {
            crate::transfer_stream_recv_fin::record_staging_cleanup_error(
                shared,
                &key,
                err.to_string(),
            )
            .await;
            return;
        }
        Err(err) => {
            crate::transfer_stream_recv_fin::record_staging_cleanup_error(
                shared,
                &key,
                err.to_string(),
            )
            .await;
            return;
        }
    };
    {
        let mut owned = shared.retained_resumes.lock().await;
        if can_retain(&owned, &claim) {
            owned.insert(key, claim);
            drop(owned);
            crate::resume_commands::publish_resumable(shared).await;
            return;
        }
    }
    // Failures are kept and surfaced by `discard_claim`.
    let _ = crate::resume_lifecycle::discard_claim(shared, root, claim).await;
}

/// When a record accepted at `accepted_at_unix` stops being eligible.
pub(crate) fn expires_at(accepted_at_unix: u64) -> u64 {
    accepted_at_unix.saturating_add(RETENTION_SECS)
}

/// Whether a record accepted at `accepted_at_unix` is still within the
/// approved 24-hour eligibility period.
pub(crate) fn within_expiry(config: &crate::CoreConfig, accepted_at_unix: u64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|now| now.as_secs());
    #[cfg(test)]
    let now = now.map(|now| {
        now + config
            .resume_clock_offset_secs
            .load(std::sync::atomic::Ordering::SeqCst)
    });
    #[cfg(not(test))]
    let _ = config;
    now.and_then(|now| now.checked_sub(accepted_at_unix))
        .is_some_and(|age| age <= RETENTION_SECS)
}

pub(crate) fn can_retain(
    owned: &BTreeMap<String, RetainedResumeClaim>,
    claim: &RetainedResumeClaim,
) -> bool {
    let commitment = &claim.record.commitment;
    owned.len() < dropsite_transfers::MAX_RESUME_RECORDS_PER_PROFILE
        && !owned.contains_key(&claim.record.staging_key)
        && !owned
            .values()
            .any(|entry| entry.record.commitment.id == commitment.id)
        && owned
            .values()
            .filter(|entry| entry.record.commitment.sender == commitment.sender)
            .count()
            < dropsite_transfers::MAX_RESUME_RECORDS_PER_PEER
}
