//! Trust authorization without blocking async workers or the transfer registry.
//!
//! Persistent trust reads take a cross-process profile lock and may synchronize
//! storage. They run on the blocking pool. A shared gate orders them with local
//! `RevokeTrust`: an authorization decision and the registry change it guards
//! are made under one read guard, while revocation holds the write guard across
//! the store mutation and the registry sweep (`P1-01`). Lock order is gate, then
//! registry. Never acquire the gate while holding the registry.

use std::sync::Arc;

use dropsite_identity::{DeviceId, IdentityError, TrustGeneration, TrustStore};
use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::engine::RuntimeShared;
use crate::transfer_registry::RegisterError;

/// What an authorization requires of the peer's current trust record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustRequirement {
    /// The device is currently trusted.
    Member,
    /// The device is trusted under this exact uninterrupted grant. A revoked and
    /// re-paired device has a different generation.
    Generation(TrustGeneration),
}

/// A trust read whose result stays ordered with local revocation while held.
/// Drop it as soon as the guarded registry operation is done.
pub(crate) struct TrustDecision<'a> {
    _gate: RwLockReadGuard<'a, ()>,
    trusted: bool,
}

impl TrustDecision<'_> {
    pub(crate) fn trusted(&self) -> bool {
        self.trusted
    }
}

#[derive(Default)]
pub(crate) struct TrustGate(RwLock<()>);

impl TrustGate {
    pub(crate) async fn exclusive(&self) -> RwLockWriteGuard<'_, ()> {
        self.0.write().await
    }
}

/// Evaluate a requirement on the calling (blocking) thread. Storage errors deny.
pub(crate) fn satisfies(store: &dyn TrustStore, peer: &DeviceId, need: TrustRequirement) -> bool {
    match need {
        TrustRequirement::Member => store.is_trusted(peer).unwrap_or(false),
        TrustRequirement::Generation(expected) => {
            store.trust_generation(peer).ok().flatten() == Some(expected)
        }
    }
}

impl RuntimeShared {
    /// Run a trust-store operation on the blocking pool.
    pub(crate) async fn trust_blocking<T: Send + 'static>(
        &self,
        op: impl FnOnce(&dyn TrustStore) -> Result<T, IdentityError> + Send + 'static,
    ) -> Result<T, IdentityError> {
        let store = Arc::clone(&self.trust);
        tokio::task::spawn_blocking(move || op(store.as_ref()))
            .await
            .map_err(|err| IdentityError::TrustStore(format!("trust worker failed: {err}")))?
    }

    /// Read trust off the runtime and keep the result ordered with local revocation.
    pub(crate) async fn trust_decision(
        &self,
        peer: DeviceId,
        need: TrustRequirement,
    ) -> TrustDecision<'_> {
        let gate = self.trust_gate.0.read().await;
        let trusted = self
            .trust_blocking(move |store| Ok(satisfies(store, &peer, need)))
            .await
            .unwrap_or(false);
        TrustDecision {
            _gate: gate,
            trusted,
        }
    }

    /// Admission read for a single-file transfer. When resume is negotiated, the
    /// peer's current generation is read in the same storage operation so the
    /// transfer can be bound to the grant that admitted it. Bind it before
    /// dropping the decision.
    pub(crate) async fn admission_decision(
        &self,
        peer: DeviceId,
        resume: bool,
    ) -> (TrustDecision<'_>, Option<TrustGeneration>) {
        let gate = self.trust_gate.0.read().await;
        let (trusted, generation) = self
            .trust_blocking(move |store| {
                if resume && let Ok(Some(generation)) = store.trust_generation(&peer) {
                    return Ok((true, Some(generation)));
                }
                Ok((satisfies(store, &peer, TrustRequirement::Member), None))
            })
            .await
            .unwrap_or((false, None));
        let decision = TrustDecision {
            _gate: gate,
            trusted,
        };
        (decision, generation)
    }

    /// The generation a resume-negotiated transfer was bound to at admission.
    pub(crate) async fn bound_generation(&self, local_id: u64) -> Option<TrustGeneration> {
        match self
            .transfer_registry
            .lock()
            .await
            .trust_requirement(local_id)
        {
            TrustRequirement::Generation(generation) => Some(generation),
            TrustRequirement::Member => None,
        }
    }

    /// Atomically confirm a registered transfer is not cancelled and its peer still
    /// satisfies the transfer's requirement. A transfer bound to a resume trust
    /// generation requires that exact generation (`P1-13`).
    pub(crate) async fn check_transfer_authorized(
        &self,
        local_id: u64,
        peer: DeviceId,
    ) -> Result<(), RegisterError> {
        let need = self
            .transfer_registry
            .lock()
            .await
            .trust_requirement(local_id);
        let decision = self.trust_decision(peer, need).await;
        let registry = self.transfer_registry.lock().await;
        registry.check_active_and_trusted(local_id, || decision.trusted())
    }
}
