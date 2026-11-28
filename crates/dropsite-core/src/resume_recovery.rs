use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_identity::{DeviceId, TrustStore};
use dropsite_transfers::{
    ConfinedReceiveRoot, ResourceBudgetManager, RetainedResumeClaim,
    claim_retained_single_file_resume,
};

use crate::CoreError;

const RETENTION_SECS: u64 = 24 * 60 * 60;
const MAX_RETAINED_PROFILE: usize = 8;
const MAX_RETAINED_PER_PEER: usize = 2;

/// Restore the sole Core owner for a durable receiver record before opening
/// the listener. Invalid, expired, or excess records are deleted under lock.
pub(crate) async fn claim_on_startup(
    root: Arc<ConfinedReceiveRoot>,
    key: String,
    budgets: ResourceBudgetManager,
    trust: Arc<dyn TrustStore>,
    local: DeviceId,
    owned: &mut BTreeMap<String, RetainedResumeClaim>,
) -> Result<bool, CoreError> {
    let root_for_worker = root.clone();
    let claim = tokio::task::spawn_blocking(move || {
        claim_retained_single_file_resume(&root_for_worker, &key, &budgets)
    })
    .await
    .map_err(|e| {
        CoreError::Transfer(dropsite_transfers::TransferError::Io(format!(
            "resume claim worker failed: {e}"
        )))
    })??;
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
    let eligible = record.commitment.receiver == local
        && checked_trust == Some(generation)
        && within_expiry(record.accepted_at_unix)
        && can_retain(owned, &claim);
    if eligible {
        owned.insert(record.staging_key.clone(), claim);
        Ok(true)
    } else {
        tokio::task::spawn_blocking(move || claim.discard(&root))
            .await
            .map_err(|e| {
                CoreError::Transfer(dropsite_transfers::TransferError::Io(format!(
                    "resume discard worker failed: {e}"
                )))
            })??;
        Ok(false)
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
            && within_expiry(record.accepted_at_unix)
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
            return;
        }
    }
    match tokio::task::spawn_blocking(move || claim.discard(&root)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            crate::transfer_stream_recv_fin::record_staging_cleanup_error(
                shared,
                &key,
                err.to_string(),
            )
            .await
        }
        Err(err) => {
            crate::transfer_stream_recv_fin::record_staging_cleanup_error(
                shared,
                &key,
                err.to_string(),
            )
            .await
        }
    }
}

pub(crate) fn within_expiry(accepted_at_unix: u64) -> bool {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| now.as_secs().checked_sub(accepted_at_unix))
        .is_some_and(|age| age <= RETENTION_SECS)
}

fn can_retain(owned: &BTreeMap<String, RetainedResumeClaim>, claim: &RetainedResumeClaim) -> bool {
    let commitment = &claim.record.commitment;
    owned.len() < MAX_RETAINED_PROFILE
        && !owned.contains_key(&claim.record.staging_key)
        && !owned
            .values()
            .any(|entry| entry.record.commitment.id == commitment.id)
        && owned
            .values()
            .filter(|entry| entry.record.commitment.sender == commitment.sender)
            .count()
            < MAX_RETAINED_PER_PEER
}
