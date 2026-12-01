//! Receiver ownership of retained resume stages.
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

const FOLDER_STAGE_PREFIX: &str = "folder-resume-";
pub const FOLDER_RESUME_RECORD_NAME: &str = "folder-resume.cbor";
pub(crate) const FOLDER_RESUME_TEMP_NAME: &str = "folder-resume.tmp";

/// The receiver is part of the stage name from its creation. Recovery can
/// leave foreign stages untouched even after an interrupted record write or
/// cleanup. Pre-Slice-2 scanners only enumerate bare 32-hex names.
pub fn folder_resume_staging_key(receiver: DeviceId, nonce: &str) -> Result<String, TransferError> {
    crate::confinement::validate_staging_key(nonce)?;
    Ok(format!(
        "{FOLDER_STAGE_PREFIX}{}-{nonce}",
        receiver.to_hex()
    ))
}

pub(crate) fn folder_resume_stage_owner(key: &str) -> Option<DeviceId> {
    let (receiver, nonce) = key.strip_prefix(FOLDER_STAGE_PREFIX)?.split_once('-')?;
    crate::confinement::validate_staging_key(nonce).ok()?;
    DeviceId::from_hex(receiver).ok()
}

pub(crate) fn validate_folder_staging_key(key: &str) -> Result<(), TransferError> {
    if folder_resume_stage_owner(key).is_some() {
        return Ok(());
    }
    crate::confinement::validate_staging_key(key)
}
