//! Shared D4 receiver admission. A reservation lasts for the entire lifetime
//! of its stage, including restarts, retry activation and incomplete cleanup.

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use cap_std::fs::Dir;
use dropsite_identity::DeviceId;
use dropsite_protocol::{decode_canonical_bounded, encode_cde_bounded};
use serde::{Deserialize, Serialize};

use crate::confinement::STAGING_DIR_NAME;
use crate::platform::{
    open_child_dir_nofollow, open_child_file_create_new_nofollow, open_child_file_nofollow,
    open_receive_root_dir, sync_dir_handle, sync_file_durable_level, verify_staging_dir_security,
};
use crate::resume_ownership::validate_folder_staging_key;
use crate::resume_store_fs::{lock_resume_store, open_resume_store};
use crate::{
    ConfinedReceiveRoot, FileIdentity, MAX_RESUME_RECORDS_PER_PEER, MAX_RESUME_RECORDS_PER_PROFILE,
    ResourceBudgetManager, TransferError,
};

// Separate from the independently reconciled sender store and its legacy binaries.
const DIRECTORY: &str = ".dropsite-receiver-resume";
const LOCK: &str = ".capacity.lock";
const INDEX: &str = "capacity.cbor";
const TEMP: &str = "capacity.tmp";
const MAX_PATH_BYTES: usize = 4096;
const MAX_INDEX_BYTES: usize = MAX_RESUME_RECORDS_PER_PROFILE * (MAX_PATH_BYTES + 512);

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Reservation {
    receive_root: PathBuf,
    staging_identity: FileIdentity,
    key: String,
    peer: DeviceId,
}

impl Reservation {
    fn validate(&self) -> Result<(), TransferError> {
        validate_folder_staging_key(&self.key)?;
        if !self.receive_root.is_absolute() || self.receive_root.as_os_str().len() > MAX_PATH_BYTES
        {
            return Err(TransferError::Io(
                "invalid receive capacity root path".into(),
            ));
        }
        Ok(())
    }

    fn stage_present(&self, current: &ConfinedReceiveRoot) -> Result<bool, TransferError> {
        if current.staging_identity() == self.staging_identity {
            return stage_present(current.staging_dir(), &self.key);
        }
        let (parent, parent_evidence) = open_receive_root_dir(&self.receive_root)?;
        let (staging, evidence) =
            open_child_dir_nofollow(&parent, STAGING_DIR_NAME, Some(parent_evidence.identity))?;
        verify_staging_dir_security(&staging)?;
        if evidence.identity != self.staging_identity {
            return Err(TransferError::Io(
                "receive capacity root identity changed".into(),
            ));
        }
        stage_present(&staging, &self.key)
    }
}

fn stage_present(staging: &Dir, key: &str) -> Result<bool, TransferError> {
    match staging.symlink_metadata(key) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // Cleanup can unlink the stage before flushing its parent. Order
            // durable release before publishing an index that reuses the slot.
            let _ = sync_dir_handle(staging)?;
            Ok(false)
        }
        Err(err) => Err(TransferError::Io(format!(
            "inspect reserved receive stage failed: {err}"
        ))),
    }
}

/// Atomically establish or recover a profile-wide capacity reservation. Call
/// only while the stage liveness lock is held and before persisting eligibility.
/// Absent stages are reaped under the profile lock. Unreachable roots and
/// unreadable records fail closed so an unfinished stage cannot lose its charge.
pub fn reserve_receiver_resume_stage(
    profile: &Path,
    root: &ConfinedReceiveRoot,
    key: &str,
    peer: DeviceId,
    budgets: &ResourceBudgetManager,
) -> Result<(), TransferError> {
    // The store, its lock and both handles for probing a different root.
    let _permits = (0..4)
        .map(|_| budgets.try_acquire_open_file())
        .collect::<Result<Vec<_>, _>>()?;
    let incoming = Reservation {
        receive_root: std::path::absolute(root.root_path())
            .map_err(|e| TransferError::Io(format!("resolve receive capacity path failed: {e}")))?,
        staging_identity: root.staging_identity(),
        key: key.to_owned(),
        peer,
    };
    incoming.validate()?;
    if !incoming.stage_present(root)? {
        return Err(TransferError::Io(
            "receive capacity stage is missing".into(),
        ));
    }
    let dir = open_resume_store(profile, DIRECTORY)?;
    let _lock = lock_resume_store(&dir, LOCK)?;
    let mut retained = Vec::new();
    for slot in load_index(&dir)? {
        if slot.stage_present(root)? {
            retained.push(slot);
        }
    }
    if let Some(owned) = retained
        .iter()
        .find(|slot| slot.staging_identity == incoming.staging_identity && slot.key == incoming.key)
    {
        return if owned.peer == incoming.peer {
            Ok(())
        } else {
            Err(TransferError::Io(
                "receive capacity stage peer changed".into(),
            ))
        };
    }
    if retained.len() >= MAX_RESUME_RECORDS_PER_PROFILE
        || retained.iter().filter(|slot| slot.peer == peer).count() >= MAX_RESUME_RECORDS_PER_PEER
    {
        return Err(TransferError::ResumeCapacityExhausted(
            "receiver resume limit reached".into(),
        ));
    }
    retained.push(incoming);
    persist_index(&dir, &retained)
}

fn load_index(dir: &Dir) -> Result<Vec<Reservation>, TransferError> {
    match dir.symlink_metadata(INDEX) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(TransferError::Io(format!(
                "inspect receive capacity index failed: {err}"
            )));
        }
    }
    let (file, evidence) = open_child_file_nofollow(dir, INDEX, None, true)?;
    if evidence.size > MAX_INDEX_BYTES as u64 {
        return Err(TransferError::Io("receive capacity index too large".into()));
    }
    let mut bytes = Vec::with_capacity(evidence.size as usize);
    file.take(MAX_INDEX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| TransferError::Io(format!("read receive capacity index failed: {e}")))?;
    let slots: Vec<Reservation> = decode_canonical_bounded(&bytes, MAX_INDEX_BYTES)?;
    if slots.len() > MAX_RESUME_RECORDS_PER_PROFILE {
        return Err(TransferError::Io(
            "receive capacity index exceeds profile limit".into(),
        ));
    }
    for slot in &slots {
        slot.validate()?;
    }
    Ok(slots)
}

fn persist_index(dir: &Dir, slots: &[Reservation]) -> Result<(), TransferError> {
    let bytes = encode_cde_bounded(&slots, MAX_INDEX_BYTES)?;
    match dir.remove_file(TEMP) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(TransferError::Io(format!(
                "remove temporary receive capacity index failed: {err}"
            )));
        }
    }
    let (mut file, _) = open_child_file_create_new_nofollow(dir, TEMP, None)?;
    file.write_all(&bytes)
        .map_err(|e| TransferError::Io(format!("write receive capacity index failed: {e}")))?;
    let _ = sync_file_durable_level(&file)?;
    drop(file);
    dir.rename(TEMP, dir, INDEX)
        .map_err(|e| TransferError::Io(format!("replace receive capacity index failed: {e}")))?;
    let _ = sync_dir_handle(dir)?;
    Ok(())
}
