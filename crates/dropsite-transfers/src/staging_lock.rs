use std::fs::{File, TryLockError};
use std::io::ErrorKind;

use cap_std::fs::Dir;

use crate::confined_remove::{CleanupOpGuard, remove_dir_if_present, remove_dir_tree_confined};
use crate::confinement::{
    ConfinedReceiveRoot, STAGED_PAYLOAD_NAME, STAGING_COORD_LOCK_NAME, STAGING_LOCK_NAME,
    StagedTransfer, validate_staging_key,
};
use crate::platform::{
    OpenChildDirOutcome, OpenRwOutcome, open_child_dir_nofollow_classified,
    open_child_file_rw_nofollow, remove_non_dir_or_reparse_entry, sync_dir_handle,
};
use crate::{FileIdentity, OpenFilePermit, TransferError};

/// Deterministic crash-injection hooks between staging cleanup steps (`P1-04`).
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy)]
pub struct CleanupFaultHooks {
    pub crash_after_tree_delete: bool,
    pub crash_after_manifest_delete: bool,
    pub crash_after_journal_delete: bool,
}

/// Owns the persistent staging directory handle, kernel liveness lock (`staging.lock`), and its
/// `OpenFilePermit` while `payload_file` is moved into streaming I/O (`P1-17`).
pub struct StagedCleanupHandle {
    pub staging_key: String,
    pub transfer_dir: Dir,
    pub lock_file: File,
    pub _lock_permit: OpenFilePermit,
}

impl StagedCleanupHandle {
    pub fn reassemble(self, payload_file: File, open_permit: OpenFilePermit) -> StagedTransfer {
        StagedTransfer {
            staging_key: self.staging_key,
            transfer_dir: self.transfer_dir,
            payload_file,
            lock_file: self.lock_file,
            _open_permit: open_permit,
            _lock_permit: self._lock_permit,
        }
    }

    pub fn cleanup(self, root: &ConfinedReceiveRoot) -> Result<(), TransferError> {
        let Self {
            staging_key,
            transfer_dir,
            lock_file,
            _lock_permit,
        } = self;
        let res = root.cleanup_owned_staging(&staging_key, transfer_dir, lock_file);
        drop(_lock_permit);
        res
    }
}

impl StagedTransfer {
    pub fn into_streaming_parts(self) -> (File, OpenFilePermit, StagedCleanupHandle) {
        let Self {
            staging_key,
            transfer_dir,
            payload_file,
            lock_file,
            _open_permit,
            _lock_permit,
        } = self;
        (
            payload_file,
            _open_permit,
            StagedCleanupHandle {
                staging_key,
                transfer_dir,
                lock_file,
                _lock_permit,
            },
        )
    }

    pub fn cleanup(self, root: &ConfinedReceiveRoot) -> Result<(), TransferError> {
        let (payload_file, open_permit, handle) = self.into_streaming_parts();
        drop(payload_file);
        drop(open_permit);
        handle.cleanup(root)
    }
}

/// Open or exclusively create a lock file (`name`) using strict no-follow handle verification
/// (regular file, `nlink == 1`, same device/volume, matching Unix euid). Separates existing-open
/// from exclusive `create_new` (`O_CREAT | O_EXCL`) with bounded retry on creation races, avoiding
/// concurrent `O_CREAT`-without-`O_EXCL` `ENOENT` failures observed on macOS CI.
fn open_or_create_lock_file_nofollow(
    parent_dir: &Dir,
    name: &str,
    expected_root: FileIdentity,
    label: &str,
) -> Result<File, TransferError> {
    let mut last_detail = "retry limit exceeded";
    for _ in 0..16 {
        match open_child_file_rw_nofollow(parent_dir, name, false, Some(expected_root))? {
            OpenRwOutcome::Opened(f) => return Ok(f),
            OpenRwOutcome::NotFound => {}
            OpenRwOutcome::AlreadyExists => {
                unreachable!("non-create open cannot return AlreadyExists")
            }
        }
        match open_child_file_rw_nofollow(parent_dir, name, true, Some(expected_root))? {
            OpenRwOutcome::Opened(f) => return Ok(f),
            OpenRwOutcome::AlreadyExists => {
                last_detail = "creation race (AlreadyExists)";
                std::thread::yield_now();
            }
            OpenRwOutcome::NotFound => {
                last_detail = "concurrent removal (NotFound)";
                std::thread::yield_now();
            }
        }
    }
    Err(TransferError::Io(format!(
        "open {label} failed: {last_detail}"
    )))
}

pub(crate) fn open_or_create_coord_lock_file(
    staging_dir: &Dir,
    staging_id: FileIdentity,
) -> Result<File, TransferError> {
    open_or_create_lock_file_nofollow(
        staging_dir,
        STAGING_COORD_LOCK_NAME,
        staging_id,
        "staging coordination lock",
    )
}

pub(crate) fn open_or_create_staging_lock_file(
    transfer_dir: &Dir,
    staging_id: FileIdentity,
) -> Result<File, TransferError> {
    open_or_create_lock_file_nofollow(
        transfer_dir,
        STAGING_LOCK_NAME,
        staging_id,
        "staging liveness lock",
    )
}

pub(crate) fn acquire_staging_coord_lock(
    staging_dir: &Dir,
    staging_id: FileIdentity,
) -> Result<File, TransferError> {
    let lock_file = open_or_create_coord_lock_file(staging_dir, staging_id)?;
    lock_file
        .lock()
        .map_err(|e| TransferError::Io(format!("acquire staging coordination lock failed: {e}")))?;
    Ok(lock_file)
}

pub(crate) fn cleanup_transfer_staging_locked(
    staging_dir: &Dir,
    staging_id: FileIdentity,
    staging_key: &str,
    op: &CleanupOpGuard<'_>,
) -> Result<(), TransferError> {
    cleanup_transfer_staging_locked_with_hooks(
        staging_dir,
        staging_id,
        staging_key,
        CleanupFaultHooks::default(),
        op,
    )
}

pub(crate) fn cleanup_transfer_staging_locked_with_hooks(
    staging_dir: &Dir,
    staging_id: FileIdentity,
    staging_key: &str,
    hooks: CleanupFaultHooks,
    op: &CleanupOpGuard<'_>,
) -> Result<(), TransferError> {
    let tdir_permit = op.acquire_handle();
    let tdir = match open_child_dir_nofollow_classified(staging_dir, staging_key, Some(staging_id))?
    {
        OpenChildDirOutcome::Opened(d, _) => d,
        OpenChildDirOutcome::NotFound => return Ok(()),
        OpenChildDirOutcome::NotDirectoryOrLink(_) => {
            drop(tdir_permit);
            remove_non_dir_or_reparse_entry(staging_dir, staging_key)?;
            let _ = sync_dir_handle(staging_dir)?;
            return Ok(());
        }
    };
    remove_dir_tree_confined(
        &tdir,
        crate::folder_confinement::STAGED_FOLDER_TREE_NAME,
        Some(staging_id),
        op,
    )?;
    if hooks.crash_after_tree_delete {
        return Err(TransferError::Io(
            "simulated crash after payload-tree delete".into(),
        ));
    }
    for name in [
        STAGED_PAYLOAD_NAME,
        crate::resume_checkpoint::RESUME_PROOF_NAME,
        crate::resume_checkpoint::RESUME_RECORD_NAME,
        crate::resume_checkpoint::RESUME_TEMP_NAME,
        crate::resume_ownership::FOLDER_RESUME_RECORD_NAME,
        crate::resume_ownership::FOLDER_RESUME_TEMP_NAME,
        crate::folder_resume_payload::PROGRESS,
        crate::folder_resume_payload::PROGRESS_TEMP,
        crate::folder_resume_payload::PROOF,
        crate::folder_confinement::STAGED_MANIFEST_NAME,
        crate::folder_confinement::STAGED_MANIFEST_TMP_NAME,
    ] {
        remove_file_if_present(&tdir, name)?;
    }
    if hooks.crash_after_manifest_delete {
        return Err(TransferError::Io(
            "simulated crash after manifest.cbor delete".into(),
        ));
    }
    for name in ["finalize.cbor", "finalize.tmp"] {
        remove_file_if_present(&tdir, name)?;
    }
    if hooks.crash_after_journal_delete {
        return Err(TransferError::Io(
            "simulated crash after finalize.cbor delete".into(),
        ));
    }
    remove_file_if_present(&tdir, STAGING_LOCK_NAME)?;
    drop((tdir, tdir_permit));
    remove_dir_if_present(staging_dir, staging_key)?;
    let _ = sync_dir_handle(staging_dir)?;
    Ok(())
}

fn remove_file_if_present(dir: &Dir, name: &str) -> Result<(), TransferError> {
    match dir.remove_file(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TransferError::Io(format!(
            "remove staged artifact `{name}` failed: {e}"
        ))),
    }
}

pub(crate) fn verify_staging_unlocked_for_cleanup(
    staging_dir: &Dir,
    staging_id: FileIdentity,
    staging_key: &str,
    op: &CleanupOpGuard<'_>,
) -> Result<(), TransferError> {
    let _tdir_p = op.acquire_handle();
    let tdir = match open_child_dir_nofollow_classified(staging_dir, staging_key, Some(staging_id))?
    {
        OpenChildDirOutcome::Opened(d, _) => d,
        OpenChildDirOutcome::NotFound | OpenChildDirOutcome::NotDirectoryOrLink(_) => return Ok(()),
    };
    let _lock_p = op.acquire_handle();
    let lock_file =
        match open_child_file_rw_nofollow(&tdir, STAGING_LOCK_NAME, false, Some(staging_id))? {
            OpenRwOutcome::Opened(f) => f,
            OpenRwOutcome::NotFound | OpenRwOutcome::AlreadyExists => return Ok(()),
        };
    match lock_file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(TransferError::Io(format!(
            "refusing cleanup of live locked staging dir `{staging_key}`"
        ))),
        Err(TryLockError::Error(e)) => Err(TransferError::Io(format!(
            "check staging lock `{staging_key}` for cleanup failed: {e}"
        ))),
    }
}

pub(crate) struct CoordLockGuard<'a> {
    _file: File,
    _inproc: std::sync::MutexGuard<'a, ()>,
}

impl ConfinedReceiveRoot {
    /// Acquire the in-process coordination mutex BEFORE opening `.staging.lock` and locking it
    /// in the kernel so concurrent local waiters hold 0 extra OS file descriptors (`P1-02`).
    pub(crate) fn acquire_coord_lock(&self) -> Result<CoordLockGuard<'_>, TransferError> {
        let inproc = self.coord_mutex().lock().unwrap_or_else(|e| e.into_inner());
        let file = acquire_staging_coord_lock(self.staging_dir(), self.staging_identity())?;
        Ok(CoordLockGuard {
            _file: file,
            _inproc: inproc,
        })
    }

    pub fn cleanup_owned_staging(
        &self,
        staging_key: &str,
        transfer_dir: Dir,
        lock_file: File,
    ) -> Result<(), TransferError> {
        self.cleanup_owned_staging_with_hooks(
            staging_key,
            transfer_dir,
            lock_file,
            CleanupFaultHooks::default(),
        )
    }

    #[doc(hidden)]
    pub fn cleanup_owned_staging_with_hooks(
        &self,
        staging_key: &str,
        transfer_dir: Dir,
        lock_file: File,
        hooks: CleanupFaultHooks,
    ) -> Result<(), TransferError> {
        validate_staging_key(staging_key)?;
        // Strict lock hierarchy: `.staging.lock` BEFORE `cleanup_allowance.enter_op()`.
        let _coord_lock = self.acquire_coord_lock()?;
        drop(lock_file);
        drop(transfer_dir);
        let op = self.cleanup_allowance().enter_op();
        let _coord_p = op.acquire_handle();
        cleanup_transfer_staging_locked_with_hooks(
            self.staging_dir(),
            self.staging_identity(),
            staging_key,
            hooks,
            &op,
        )
    }

    /// Two-phase non-blocking folder cleanup (`P1-04`, `P1-05`).
    pub fn cleanup_owned_folder_staging(
        &self,
        staging_key: &str,
        transfer_dir: Dir,
        lock_file: File,
    ) -> Result<(), TransferError> {
        self.cleanup_owned_folder_staging_with_hooks(
            staging_key,
            transfer_dir,
            lock_file,
            CleanupFaultHooks::default(),
        )
    }

    #[doc(hidden)]
    pub fn cleanup_owned_folder_staging_with_hooks(
        &self,
        staging_key: &str,
        transfer_dir: Dir,
        lock_file: File,
        hooks: CleanupFaultHooks,
    ) -> Result<(), TransferError> {
        crate::resume_ownership::validate_folder_staging_key(staging_key)?;
        {
            let op = self.cleanup_allowance().enter_op();
            remove_dir_tree_confined(
                &transfer_dir,
                crate::folder_confinement::STAGED_FOLDER_TREE_NAME,
                Some(self.staging_identity()),
                &op,
            )?;
        }
        if hooks.crash_after_tree_delete {
            return Err(TransferError::Io(
                "simulated crash after payload-tree delete".into(),
            ));
        }
        remove_file_if_present(
            &transfer_dir,
            crate::folder_confinement::STAGED_MANIFEST_NAME,
        )?;
        remove_file_if_present(
            &transfer_dir,
            crate::folder_confinement::STAGED_MANIFEST_TMP_NAME,
        )?;
        if hooks.crash_after_manifest_delete {
            return Err(TransferError::Io(
                "simulated crash after manifest.cbor delete".into(),
            ));
        }
        let _coord_lock = self.acquire_coord_lock()?;
        drop(lock_file);
        drop(transfer_dir);
        let op = self.cleanup_allowance().enter_op();
        let _coord_p = op.acquire_handle();
        cleanup_transfer_staging_locked_with_hooks(
            self.staging_dir(),
            self.staging_identity(),
            staging_key,
            hooks,
            &op,
        )
    }

    pub(crate) fn sync_if_staging_absent(&self, staging_key: &str) -> Result<(), TransferError> {
        crate::resume_ownership::validate_folder_staging_key(staging_key)?;
        let _coord_lock = self.acquire_coord_lock()?;
        let op = self.cleanup_allowance().enter_op();
        let _coord_permit = op.acquire_handle();
        let _child_permit = op.acquire_handle();
        match open_child_dir_nofollow_classified(
            self.staging_dir(),
            staging_key,
            Some(self.staging_identity()),
        )? {
            OpenChildDirOutcome::NotFound => {
                sync_dir_handle(self.staging_dir())?;
                Ok(())
            }
            _ => Err(TransferError::Io(
                "folder staging still requires recovery".into(),
            )),
        }
    }

    pub fn cleanup_transfer_staging(&self, staging_key: &str) -> Result<(), TransferError> {
        validate_staging_key(staging_key)?;
        self.cleanup_unlocked_staging(staging_key)
    }

    pub(crate) fn cleanup_unlocked_folder_resume_staging(
        &self,
        staging_key: &str,
    ) -> Result<(), TransferError> {
        crate::resume_ownership::validate_folder_staging_key(staging_key)?;
        self.cleanup_unlocked_staging(staging_key)?;
        self.sync_if_staging_absent(staging_key)
    }

    fn cleanup_unlocked_staging(&self, staging_key: &str) -> Result<(), TransferError> {
        let _coord_lock = self.acquire_coord_lock()?;
        let op = self.cleanup_allowance().enter_op();
        let _coord_p = op.acquire_handle();
        verify_staging_unlocked_for_cleanup(
            self.staging_dir(),
            self.staging_identity(),
            staging_key,
            &op,
        )?;
        cleanup_transfer_staging_locked(
            self.staging_dir(),
            self.staging_identity(),
            staging_key,
            &op,
        )
    }
}
