//! Core ownership of retained single-file resume stages after they stop being
//! eligible: discard, failed-discard retention, and retry.
//!
//! A discard that cannot finish stays owned here. Either its claim keeps the
//! exclusive lock and reservation, or its eligibility record is already gone
//! and the remaining bytes stay charged. Nothing is released before the bytes
//! it accounts for are removed.

use std::sync::Arc;

use dropsite_transfers::{ConfinedReceiveRoot, DiscardFailure, RetainedResumeClaim};

use crate::engine::RuntimeShared;
use crate::transfer_stream_recv_fin::record_staging_cleanup_error;

/// What a discard actually achieved (P1-15). Only `Completed` and
/// `CleanupPending` mean the stage can no longer be offered for retry.
#[derive(Debug)]
pub(crate) enum DiscardOutcome {
    /// Eligibility invalidated and every byte removed.
    Completed,
    /// Eligibility durably invalidated; remnants stay charged for retry.
    CleanupPending(String),
    /// The eligibility record could not be invalidated. The claim keeps its
    /// lock and reservation in Core's retry queue.
    InvalidationFailed(String),
    /// The worker ended without reporting. Whether the record was
    /// invalidated is unknown.
    Uncertain(String),
}

pub(crate) enum DiscardResult {
    Done,
    Failed(DiscardFailure),
    /// The worker panicked and dropped the claim with its permits.
    WorkerLost(String),
}

/// Discard on the blocking pool. Returns the failure for the caller to keep.
pub(crate) async fn discard_blocking(
    root: Arc<ConfinedReceiveRoot>,
    claim: RetainedResumeClaim,
) -> DiscardResult {
    let key = claim.record.staging_key.clone();
    match tokio::task::spawn_blocking(move || claim.discard(&root)).await {
        Ok(Ok(())) => DiscardResult::Done,
        Ok(Err(failure)) => DiscardResult::Failed(failure),
        Err(error) => {
            tracing::warn!(staging_key = %key, error = %error, "resume discard worker failed");
            DiscardResult::WorkerLost(format!("resume discard worker failed: {error}"))
        }
    }
}

/// Discard a claim, keep any unfinished part charged to Core, and report
/// what was actually achieved.
pub(crate) async fn discard_claim(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    claim: RetainedResumeClaim,
) -> DiscardOutcome {
    let key = claim.record.staging_key.clone();
    match discard_blocking(root, claim).await {
        DiscardResult::Done => DiscardOutcome::Completed,
        DiscardResult::Failed(failure) => {
            let message = failure.to_string();
            let outcome = if failure.record_remains() {
                DiscardOutcome::InvalidationFailed(message)
            } else {
                DiscardOutcome::CleanupPending(message)
            };
            keep_failure(shared, failure).await;
            outcome
        }
        DiscardResult::WorkerLost(message) => {
            record_staging_cleanup_error(shared, &key, message.clone()).await;
            DiscardOutcome::Uncertain(message)
        }
    }
}

pub(crate) async fn keep_failure(shared: &Arc<RuntimeShared>, failure: DiscardFailure) {
    let key = failure.staging_key().to_owned();
    record_staging_cleanup_error(shared, &key, failure.to_string()).await;
    shared.failed_discards.lock().await.push(failure);
}

/// Retry every unfinished discard. Failures stay owned for the next attempt.
pub(crate) async fn retry_failed_discards(shared: &Arc<RuntimeShared>) {
    let pending = std::mem::take(&mut *shared.failed_discards.lock().await);
    if pending.is_empty() {
        return;
    }
    let Ok(Some(root)) = shared.get_or_open_receive_root().await else {
        shared.failed_discards.lock().await.extend(pending);
        return;
    };
    let remaining = tokio::task::spawn_blocking(move || {
        pending
            .into_iter()
            .filter_map(|failure| failure.retry(&root).err())
            .collect::<Vec<_>>()
    })
    .await;
    match remaining {
        Ok(remaining) => shared.failed_discards.lock().await.extend(remaining),
        // The panicked worker dropped the pending failures with their
        // reservations. Surface it rather than report a clean state.
        Err(error) => {
            tracing::warn!(error = %error, "resume discard retry worker failed");
            record_staging_cleanup_error(
                shared,
                "resume-discard-retry",
                format!("resume discard retry worker failed: {error}"),
            )
            .await;
        }
    }
}

/// Upper bound on how long an expired or revoked retained transfer keeps its
/// resources while Core runs. Eligibility itself is checked at every use.
pub(crate) const RESUME_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) async fn run_sweeper(
    shared: Arc<RuntimeShared>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    #[cfg(test)]
    let period = shared.config.resume_sweep_interval;
    #[cfg(not(test))]
    let period = RESUME_SWEEP_INTERVAL;
    // `start_core` runs the startup sweep before returning; begin one period later.
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = ticks.tick() => sweep_once(&shared).await,
        }
    }
}

/// Release everything whose eligibility has ended, then refresh the
/// projection. Trust storage errors are not evidence of revocation.
pub(crate) async fn sweep_once(shared: &Arc<RuntimeShared>) {
    retry_failed_discards(shared).await;
    discard_ineligible_claims(shared).await;
    crate::folder_resume_retained::discard_ineligible(shared).await;
    reconcile_sender_records(shared).await;
    crate::resume_commands::publish_resumable(shared).await;
}

async fn discard_ineligible_claims(shared: &Arc<RuntimeShared>) {
    let candidates = shared
        .retained_resumes
        .lock()
        .await
        .iter()
        .map(|(key, claim)| {
            let record = &claim.record;
            (
                key.clone(),
                record.commitment.sender,
                record.peer_trust_generation,
                record.accepted_at_unix,
            )
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return;
    }
    let peers = candidates
        .iter()
        .map(|(_, peer, _, _)| *peer)
        .collect::<std::collections::BTreeSet<_>>();
    let Ok(current) = shared
        .trust_blocking(move |trust| {
            peers
                .into_iter()
                .map(|peer| Ok((peer, trust.trust_generation(&peer)?)))
                .collect::<Result<std::collections::BTreeMap<_, _>, _>>()
        })
        .await
    else {
        return;
    };
    let ended = candidates
        .into_iter()
        .filter(|(_, peer, generation, accepted)| {
            !crate::resume_recovery::within_expiry(&shared.config, *accepted)
                || current.get(peer).copied().flatten() != Some(*generation)
        })
        .map(|(key, ..)| key)
        .collect::<Vec<_>>();
    if ended.is_empty() {
        return;
    }
    let claims = {
        let mut owned = shared.retained_resumes.lock().await;
        ended
            .iter()
            .filter_map(|key| owned.remove(key))
            .collect::<Vec<_>>()
    };
    let Ok(Some(root)) = shared.get_or_open_receive_root().await else {
        // Unreachable while claims exist; keep ownership rather than drop it.
        let mut owned = shared.retained_resumes.lock().await;
        for claim in claims {
            owned.insert(claim.record.staging_key.clone(), claim);
        }
        return;
    };
    for claim in claims {
        // Failures are kept and surfaced by `discard_claim`; the sweep retries.
        let _ = discard_claim(shared, root.clone(), claim).await;
    }
}

async fn reconcile_sender_records(shared: &Arc<RuntimeShared>) {
    let Some(profile) = shared.config.resume_state_dir.clone() else {
        return;
    };
    let policy = shared.config.handshake_policy();
    if !policy.advertise_file_resume && !policy.advertise_folder_resume {
        return;
    }
    let trust = shared.trust.clone();
    let local = shared.identity.device_id();
    let config = shared.config.clone();
    let result = tokio::task::spawn_blocking(move || {
        let store = dropsite_transfers::SenderResumeStore::open(&profile)?;
        let eligible = |peer, generation, accepted| {
            crate::resume_recovery::within_expiry(&config, accepted)
                && match trust.trust_generation(&peer) {
                    Ok(current) => current == Some(generation),
                    Err(_) => true,
                }
        };
        if policy.advertise_file_resume {
            store.retain(|record| {
                record.commitment.sender == local
                    && eligible(
                        record.commitment.receiver,
                        record.receiver_trust_generation,
                        record.accepted_at_unix,
                    )
            })?;
        }
        if policy.advertise_folder_resume {
            store.retain_folders(|record| {
                record.commitment.sender != local
                    || eligible(
                        record.commitment.receiver,
                        record.receiver_trust_generation,
                        record.accepted_at_unix,
                    )
            })?;
        }
        Ok::<_, dropsite_transfers::TransferError>(())
    })
    .await;
    if let Ok(Err(error)) = result {
        tracing::warn!(error = %error, "sender resume reconciliation failed");
    }
}
