//! Receiver ownership of retained single-file resume stages.
//!
//! Several local identities may share one receive directory. A retained stage
//! belongs to the identity named as receiver in its commitment; no other
//! identity may claim, charge, or delete it.

use dropsite_identity::DeviceId;

use crate::platform::{open_child_dir_nofollow, verify_staging_dir_security};
use crate::{ConfinedReceiveRoot, ResourceBudgetManager, TransferError};

/// Read the receiver named by a retained stage's record without taking its
/// liveness lock. The record is only ever replaced by rename, and the
/// commitment never changes within a stage, so an unlocked read cannot
/// observe a different owner. A stage owned elsewhere is not touched.
pub fn retained_resume_receiver(
    root: &ConfinedReceiveRoot,
    key: &str,
    budgets: &ResourceBudgetManager,
) -> Result<DeviceId, TransferError> {
    crate::confinement::validate_staging_key(key)?;
    let _dir_permit = budgets.try_acquire_open_file()?;
    let (transfer_dir, _) =
        open_child_dir_nofollow(root.staging_dir(), key, Some(root.staging_identity()))?;
    verify_staging_dir_security(&transfer_dir)?;
    let record = crate::load_single_file_resume_checkpoint(&transfer_dir, budgets)?;
    if record.staging_key != key {
        return Err(TransferError::Io(
            "resume record staging identity mismatch".into(),
        ));
    }
    Ok(record.commitment.receiver)
}
