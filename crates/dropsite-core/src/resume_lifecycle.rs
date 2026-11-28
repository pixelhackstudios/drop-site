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

/// Discard on the blocking pool. Returns the failure for the caller to keep.
pub(crate) async fn discard_blocking(
    root: Arc<ConfinedReceiveRoot>,
    claim: RetainedResumeClaim,
) -> Result<(), DiscardFailure> {
    let key = claim.record.staging_key.clone();
    match tokio::task::spawn_blocking(move || claim.discard(&root)).await {
        Ok(result) => result,
        // The worker owned the claim; a panic dropped it with its permits.
        Err(error) => {
            tracing::warn!(staging_key = %key, error = %error, "resume discard worker failed");
            Ok(())
        }
    }
}

/// Discard a claim and keep any unfinished part charged to Core.
pub(crate) async fn discard_claim(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    claim: RetainedResumeClaim,
) {
    if let Err(failure) = discard_blocking(root, claim).await {
        keep_failure(shared, failure).await;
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
        Err(error) => tracing::warn!(error = %error, "resume discard retry worker failed"),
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
        discard_claim(shared, root.clone(), claim).await;
    }
}

async fn reconcile_sender_records(shared: &Arc<RuntimeShared>) {
    let Some(profile) = shared.config.resume_state_dir.clone() else {
        return;
    };
    if !shared.config.handshake_policy().advertise_file_resume {
        return;
    }
    let trust = shared.trust.clone();
    let local = shared.identity.device_id();
    let config = shared.config.clone();
    let result = tokio::task::spawn_blocking(move || {
        dropsite_transfers::SenderResumeStore::open(&profile)?.retain(|record| {
            if record.commitment.sender != local
                || !crate::resume_recovery::within_expiry(&config, record.accepted_at_unix)
            {
                return false;
            }
            match trust.trust_generation(&record.commitment.receiver) {
                Ok(current) => current == Some(record.receiver_trust_generation),
                Err(_) => true,
            }
        })
    })
    .await;
    if let Ok(Err(error)) = result {
        tracing::warn!(error = %error, "sender resume reconciliation failed");
    }
}
