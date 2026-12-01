use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tokio::time::{MissedTickBehavior, interval};

use crate::engine::RuntimeShared;

pub(crate) const TRUST_OBSERVATION_INTERVAL: Duration = Duration::from_millis(100);

/// Recheck authenticated file attempts and generation-bound folder attempts, including while their
/// network streams are idle. Storage I/O runs outside the registry lock.
pub(crate) async fn observe(shared: Arc<RuntimeShared>, mut shutdown: oneshot::Receiver<()>) {
    #[cfg(test)]
    let period = shared.config.trust_observation_interval;
    #[cfg(not(test))]
    let period = TRUST_OBSERVATION_INTERVAL;
    let mut ticks = interval(period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = ticks.tick() => {}
        }
        let targets = shared
            .transfer_registry
            .lock()
            .await
            .transfer_trust_targets();
        if targets.is_empty() {
            continue;
        }
        let resume_peers: BTreeSet<_> = targets
            .iter()
            .filter_map(|(_, peer, generation)| generation.map(|_| *peer))
            .collect();
        let store = shared.trust.clone();
        let started = Instant::now();
        let trusted = tokio::task::spawn_blocking(move || {
            let trusted = store.list_trusted()?;
            let generations = resume_peers
                .into_iter()
                .map(|peer| (peer, store.trust_generation(&peer).ok().flatten()))
                .collect::<BTreeMap<_, _>>();
            Ok::<_, dropsite_identity::IdentityError>((
                trusted
                    .into_iter()
                    .map(|r| r.device_id)
                    .collect::<BTreeSet<_>>(),
                generations,
            ))
        })
        .await;
        tracing::trace!(
            elapsed_us = started.elapsed().as_micros() as u64,
            "transfer trust observation"
        );
        let Ok(Ok((trusted, generations))) = trusted else {
            // A storage error is not evidence of revocation. Independent
            // authorization gates still fail closed on store errors.
            continue;
        };
        let mut registry = shared.transfer_registry.lock().await;
        for (id, peer, expected) in targets {
            if !trusted.contains(&peer)
                || expected.is_some_and(|generation| {
                    generations.get(&peer).copied().flatten() != Some(generation)
                })
            {
                registry.revoke_observed_transfer(id, peer);
            }
        }
    }
}
