use std::fs::File;
use std::io::ErrorKind;
use std::path::Path;

use cap_std::fs::Dir;

use crate::confinement::create_dir_restricted_raw;
use crate::platform::{
    OpenRwOutcome, open_child_dir_nofollow, open_child_file_rw_nofollow, open_receive_root_dir,
    sync_dir_handle, verify_staging_dir_security,
};
use crate::{FileIdentity, TransferError};

pub(crate) fn open_resume_store(profile: &Path, name: &str) -> Result<Dir, TransferError> {
    let (root, evidence) = open_receive_root_dir(profile)?;
    open_resume_store_at(&root, evidence.identity, name)
}

pub(crate) fn open_resume_store_at(
    root: &Dir,
    identity: FileIdentity,
    name: &str,
) -> Result<Dir, TransferError> {
    match create_dir_restricted_raw(root, name) {
        Ok(()) => {
            let _ = sync_dir_handle(root)?;
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(TransferError::Io(format!(
                "create resume directory failed: {err}"
            )));
        }
    }
    let (dir, _) = open_child_dir_nofollow(root, name, Some(identity))?;
    verify_staging_dir_security(&dir)?;
    Ok(dir)
}

pub(crate) fn lock_resume_store(dir: &Dir, name: &str) -> Result<File, TransferError> {
    for _ in 0..16 {
        match open_child_file_rw_nofollow(dir, name, false, None)? {
            OpenRwOutcome::Opened(file) => {
                file.lock()
                    .map_err(|e| TransferError::Io(format!("lock resume store failed: {e}")))?;
                return Ok(file);
            }
            OpenRwOutcome::NotFound => {}
            OpenRwOutcome::AlreadyExists => unreachable!("existing-open cannot create"),
        }
        match open_child_file_rw_nofollow(dir, name, true, None)? {
            OpenRwOutcome::Opened(file) => {
                file.lock()
                    .map_err(|e| TransferError::Io(format!("lock resume store failed: {e}")))?;
                return Ok(file);
            }
            OpenRwOutcome::NotFound | OpenRwOutcome::AlreadyExists => std::thread::yield_now(),
        }
    }
    Err(TransferError::Io(
        "resume lock creation race limit exceeded".into(),
    ))
}
