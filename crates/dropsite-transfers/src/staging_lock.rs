use std::fs::{File, TryLockError};
use std::io::ErrorKind;

use cap_std::fs::{Dir, OpenOptions};

use crate::confinement::{
    ConfinedReceiveRoot, STAGED_PAYLOAD_NAME, STAGING_COORD_LOCK_NAME, STAGING_LOCK_NAME,
    StagedTransfer, validate_staging_key,
};
use crate::platform::sync_dir_handle;
use crate::{OpenFilePermit, TransferError};

/// Owns the persistent staging directory handle, kernel liveness lock (`staging.lock`), and its
/// `OpenFilePermit` while `payload_file` is moved into streaming I/O (`P1-17`).
pub struct StagedCleanupHandle {
    pub staging_key: String,
    pub transfer_dir: Dir,
    pub lock_file: File,
    pub _lock_permit: OpenFilePermit,
}

impl StagedCleanupHandle {
    pub fn reassemble(
        self,
        payload_file: File,
        open_permit: OpenFilePermit,
    ) -> StagedTransfer {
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
        let Self { staging_key, transfer_dir, lock_file, _lock_permit } = self;
        let res = root.cleanup_owned_staging(&staging_key, transfer_dir, lock_file);
        drop(_lock_permit);
        res
    }
}

impl StagedTransfer {
    /// Split `payload_file` and its permit for streaming I/O while keeping `staging.lock` and its
    /// budget permit bound together in `StagedCleanupHandle`.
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
            StagedCleanupHandle { staging_key, transfer_dir, lock_file, _lock_permit },
        )
    }

    /// Close `payload_file`, release its permit, and run race-resistant owned cleanup before
    /// dropping the persistent lock permit (`P1-17`).
    pub fn cleanup(self, root: &ConfinedReceiveRoot) -> Result<(), TransferError> {
        let (payload_file, open_permit, handle) = self.into_streaming_parts();
        drop(payload_file);
        drop(open_permit);
        handle.cleanup(root)
    }
}

/// Acquire the staging-root coordination kernel lock (`.dropsite-staging/.staging.lock`).
///
/// Never unlinked, eliminating Unix unlink/recreate inode races and Windows sharing-violation
/// delete races. Held only transiently during staging initialization, recovery lock claiming,
/// and staging cleanup so concurrent transfers and slow recovery hashes never block each other.
pub(crate) fn acquire_staging_coord_lock(staging_dir: &Dir) -> Result<File, TransferError> {
    if let Ok(meta) = staging_dir.symlink_metadata(STAGING_COORD_LOCK_NAME)
        && (meta.is_symlink() || !meta.is_file())
    {
        return Err(TransferError::Io(
            "hostile staging coordination lock entry (symlink or non-regular file)".into(),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = staging_dir
        .open_with(STAGING_COORD_LOCK_NAME, &opts)
        .map_err(|e| TransferError::Io(format!("open staging coordination lock failed: {e}")))?
        .into_std();
    lock_file
        .lock()
        .map_err(|e| TransferError::Io(format!("acquire staging coordination lock failed: {e}")))?;
    Ok(lock_file)
}

/// Remove a staging directory and its known DropSite artifacts while caller already holds
/// `.dropsite-staging/.staging.lock` and has dropped any owned handles inside `<staging_key>/`.
pub(crate) fn cleanup_transfer_staging_locked(
    staging_dir: &Dir,
    staging_key: &str,
) -> Result<(), TransferError> {
    let tdir = match staging_dir.open_dir(staging_key) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open staging dir `{staging_key}` for cleanup failed: {e}"
            )));
        }
    };
    remove_dir_tree_confined(&tdir, crate::folder_confinement::STAGED_FOLDER_TREE_NAME)?;
    for name in [
        STAGED_PAYLOAD_NAME,
        crate::folder_confinement::STAGED_MANIFEST_NAME,
        crate::folder_confinement::STAGED_MANIFEST_TMP_NAME,
        "finalize.cbor",
        "finalize.tmp",
        STAGING_LOCK_NAME,
    ] {
        remove_file_if_present(&tdir, name)?;
    }
    drop(tdir);
    remove_dir_if_present(staging_dir, staging_key)?;
    let _ = sync_dir_handle(staging_dir)?;
    Ok(())
}

fn remove_file_if_present(dir: &Dir, name: &str) -> Result<(), TransferError> {
    match dir.remove_file(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TransferError::Io(format!("remove staged artifact `{name}` failed: {e}"))),
    }
}

fn remove_dir_if_present(dir: &Dir, name: &str) -> Result<(), TransferError> {
    match dir.remove_dir(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TransferError::Io(format!("remove staging dir `{name}` failed: {e}"))),
    }
}

/// Recursively remove a confined directory tree without following symlinks (`Sec 4`).
pub(crate) fn remove_dir_tree_confined(parent: &Dir, name: &str) -> Result<(), TransferError> {
    let meta = match parent.symlink_metadata(name) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(TransferError::Io(format!("inspect staged tree `{name}` failed: {e}"))),
    };
    if meta.is_symlink() || !meta.is_dir() {
        return remove_file_if_present(parent, name);
    }
    let sub = parent
        .open_dir(name)
        .map_err(|e| TransferError::Io(format!("open staged tree `{name}` failed: {e}")))?;
    remove_dir_contents_confined(&sub)?;
    drop(sub);
    remove_dir_if_present(parent, name)
}

fn remove_dir_contents_confined(dir: &Dir) -> Result<(), TransferError> {
    let entries = dir.entries().map_err(|e| TransferError::Io(format!("list staged dir failed: {e}")))?;
    let mut subdirs = Vec::new();
    for entry_res in entries {
        let fname = entry_res.map_err(|e| TransferError::Io(format!("read staged entry failed: {e}")))?.file_name();
        let meta = dir.symlink_metadata(&fname).map_err(|e| TransferError::Io(format!("stat staged entry failed: {e}")))?;
        if !meta.is_symlink() && meta.is_dir() {
            subdirs.push(fname);
        } else if let Err(e) = dir.remove_file(&fname)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(TransferError::Io(format!("unlink staged file failed: {e}")));
        }
    }
    for sub_name in subdirs {
        let sub = dir.open_dir(&sub_name).map_err(|e| TransferError::Io(format!("open staged subdir failed: {e}")))?;
        remove_dir_contents_confined(&sub)?;
        drop(sub);
        if let Err(e) = dir.remove_dir(&sub_name)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(TransferError::Io(format!("rmdir staged subdir failed: {e}")));
        }
    }
    Ok(())
}

/// Verify `<staging_key>/staging.lock` is not actively held by another live process before
/// allowing unowned `cleanup_transfer_staging` to proceed (caller holds `.staging.lock`).
pub(crate) fn verify_staging_unlocked_for_cleanup(
    staging_dir: &Dir,
    staging_key: &str,
) -> Result<(), TransferError> {
    let tdir = match staging_dir.open_dir(staging_key) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open staging dir `{staging_key}` for cleanup failed: {e}"
            )));
        }
    };
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    let lock_file = match tdir.open_with(STAGING_LOCK_NAME, &opts) {
        Ok(f) => f.into_std(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(TransferError::Io(format!(
                "inspect staging lock `{staging_key}` for cleanup failed: {e}"
            )));
        }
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

impl ConfinedReceiveRoot {
    pub(crate) fn acquire_coord_lock(&self) -> Result<File, TransferError> {
        acquire_staging_coord_lock(self.staging_dir())
    }

    /// Race-resistant cleanup while transferring ownership of `transfer_dir` and `lock_file`
    /// (`P1-17`): acquires `.staging.lock` BEFORE dropping `lock_file` so concurrent recovery can
    /// never slip into the gap between lock release and directory removal.
    pub fn cleanup_owned_staging(
        &self,
        staging_key: &str,
        transfer_dir: Dir,
        lock_file: File,
    ) -> Result<(), TransferError> {
        validate_staging_key(staging_key)?;
        let _coord_lock = self.acquire_coord_lock()?;
        drop(lock_file);
        drop(transfer_dir);
        cleanup_transfer_staging_locked(self.staging_dir(), staging_key)
    }

    /// Two-phase non-blocking folder cleanup (`Rev 2 Plan §6.1`):
    /// - Phase 1 (holding ONLY per-transfer `staging.lock`, NOT `.staging.lock`): recursively delete
    ///   `payload-tree/` and unlink `manifest.cbor`/`manifest.tmp` so sibling transfers and startup
    ///   recovery are never blocked during large-tree cleanup.
    /// - Phase 2 (acquiring `.staging.lock` briefly): drop `lock_file` & `transfer_dir`, unlink
    ///   remaining metadata files, remove `<staging_key>/`, and sync `.dropsite-staging/`.
    pub fn cleanup_owned_folder_staging(
        &self,
        staging_key: &str,
        transfer_dir: Dir,
        lock_file: File,
    ) -> Result<(), TransferError> {
        validate_staging_key(staging_key)?;
        // Phase 1: outside `.staging.lock`, protected by exclusive `lock_file`.
        remove_dir_tree_confined(&transfer_dir, crate::folder_confinement::STAGED_FOLDER_TREE_NAME)?;
        for name in [
            crate::folder_confinement::STAGED_MANIFEST_NAME,
            crate::folder_confinement::STAGED_MANIFEST_TMP_NAME,
        ] {
            remove_file_if_present(&transfer_dir, name)?;
        }
        // Phase 2: brief `.staging.lock` window for final lock release + rmdir.
        let _coord_lock = self.acquire_coord_lock()?;
        drop(lock_file);
        drop(transfer_dir);
        cleanup_transfer_staging_locked(self.staging_dir(), staging_key)
    }

    /// Clean up an already-unowned staging directory under `.staging.lock`, refusing removal if
    /// another live process holds `<staging_key>/staging.lock` (`P1-17`).
    pub fn cleanup_transfer_staging(&self, staging_key: &str) -> Result<(), TransferError> {
        validate_staging_key(staging_key)?;
        let _coord_lock = self.acquire_coord_lock()?;
        verify_staging_unlocked_for_cleanup(self.staging_dir(), staging_key)?;
        cleanup_transfer_staging_locked(self.staging_dir(), staging_key)
    }
}
