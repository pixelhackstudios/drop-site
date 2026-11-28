//! Receiver authorization at the publication instant (review finding P1-14).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dropsite_identity::DeviceId;

use crate::engine::RuntimeShared;

/// Authorization at the publication instant (P1-14). The earlier check in
/// `check_auth_or_cancel` runs before the blocking finalizer's syncs and
/// journal writes; a trust change in any process during that work must still
/// prevent publication. The rename runs under the trust store's lock, so it is
/// ordered entirely before or after every revocation or re-pairing.
pub(crate) struct PublicationGuard {
    trust: Arc<dyn dropsite_identity::TrustStore>,
    peer: DeviceId,
    required: Option<dropsite_identity::TrustGeneration>,
    pub(crate) denied: Arc<AtomicBool>,
    #[cfg(test)]
    before: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl PublicationGuard {
    pub(crate) async fn new(shared: &Arc<RuntimeShared>, local_id: u64, peer: DeviceId) -> Self {
        let need = shared
            .transfer_registry
            .lock()
            .await
            .trust_requirement(local_id);
        Self {
            trust: shared.trust.clone(),
            peer,
            required: match need {
                crate::trust_gate::TrustRequirement::Member => None,
                crate::trust_gate::TrustRequirement::Generation(generation) => Some(generation),
            },
            denied: Arc::default(),
            #[cfg(test)]
            before: shared.config.before_publication.clone(),
        }
    }

    /// Storage errors deny, as at every other authorization point.
    pub(crate) fn commit(&self, rename: &mut dyn FnMut()) -> bool {
        #[cfg(test)]
        if let Some(before) = &self.before {
            before();
        }
        let committed = self
            .trust
            .commit_if_trusted(&self.peer, self.required, rename)
            .unwrap_or(false);
        if !committed {
            self.denied.store(true, Ordering::SeqCst);
        }
        committed
    }
}
