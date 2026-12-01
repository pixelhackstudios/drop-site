use std::sync::Arc;

use dropsite_identity::DeviceId;
use dropsite_transfers::{
    ConfinedReceiveRoot, ResourceBudgetManager, TransferError, reserve_receiver_resume_stage,
};

use crate::engine::RuntimeShared;

/// Reserve before acknowledging eligibility. The owned stage itself keeps the
/// reservation across restarts and active/dormant transitions.
pub(crate) async fn reserve(
    shared: &RuntimeShared,
    root: Arc<ConfinedReceiveRoot>,
    key: String,
    peer: DeviceId,
) -> Result<(), TransferError> {
    #[cfg(test)]
    if shared.config.receiver_resume_capacity_exhausted {
        return Err(TransferError::ResumeCapacityExhausted(
            "receiver resume limit reached".into(),
        ));
    }
    let profile = shared
        .config
        .resume_state_dir
        .clone()
        .ok_or_else(|| TransferError::Io("receiver resume profile is unavailable".into()))?;
    reserve_in_profile(profile, root, key, peer, shared.budgets.clone()).await
}

pub(crate) async fn reserve_in_profile(
    profile: std::path::PathBuf,
    root: Arc<ConfinedReceiveRoot>,
    key: String,
    peer: DeviceId,
    budgets: ResourceBudgetManager,
) -> Result<(), TransferError> {
    tokio::task::spawn_blocking(move || {
        reserve_receiver_resume_stage(&profile, &root, &key, peer, &budgets)
    })
    .await
    .map_err(|e| TransferError::Io(format!("receiver resume admission worker failed: {e}")))?
}
