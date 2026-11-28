use std::fs::File;
use std::path::{Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};

use crate::platform::{
    DurabilityLevel, RenameOutcome, atomic_rename_noreplace, available_bytes_for_dir,
    sync_dir_handle, verify_staging_dir_security,
};
use crate::{FileIdentity, OpenFilePermit, TransferError};

pub const STAGING_DIR_NAME: &str = ".dropsite-staging";
pub const STAGED_PAYLOAD_NAME: &str = "payload.part";
pub const STAGING_LOCK_NAME: &str = "staging.lock";
pub const STAGING_COORD_LOCK_NAME: &str = ".staging.lock";
pub const MAX_COLLISION_SUFFIXES: u32 = 10_000;

/// Pinned-handle confined receive directory (`INV-FS-02`).
/// All staging, journal, finalization, directory sync, and cleanup operations execute strictly
/// relative to pinned `cap_std::fs::Dir` handles (never path-only preflight checks).
pub struct ConfinedReceiveRoot {
    root_path: PathBuf,
    root_dir: Dir,
    staging_dir: Dir,
}

/// Exclusive staged transfer directory, kernel liveness lock (`P1-17`), and payload file inside
/// `.dropsite-staging/<staging_key>/`. `staging_key` is receiver-owned and independent of sender `TransferId`.
/// Accounts for BOTH persistent OS file handles (`payload_file` + `lock_file`) via `OpenFilePermit`s.
pub struct StagedTransfer {
    pub staging_key: String,
    pub transfer_dir: Dir,
    pub payload_file: File,
    pub lock_file: File,
    pub _open_permit: OpenFilePermit,
    pub _lock_permit: OpenFilePermit,
}

impl ConfinedReceiveRoot {
    pub fn open(root: &Path) -> Result<Self, TransferError> {
        match std::fs::symlink_metadata(root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(TransferError::Io(
                        "receive_dir must be a real directory (symlinks forbidden)".into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(root)
                    .map_err(|e| TransferError::Io(format!("create receive_dir failed: {e}")))?;
            }
            Err(e) => {
                return Err(TransferError::Io(format!("inspect receive_dir failed: {e}")));
            }
        }

        let root_dir = Dir::open_ambient_dir(root, ambient_authority())
            .map_err(|e| TransferError::Io(format!("open confined receive_dir failed: {e}")))?;

        let mut created_staging = false;
        match root_dir.symlink_metadata(STAGING_DIR_NAME) {
            Ok(meta) => {
                if meta.is_symlink() || !meta.is_dir() {
                    return Err(TransferError::Io(
                        "hostile .dropsite-staging entry (symlink or non-directory)".into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match create_dir_restricted_raw(&root_dir, STAGING_DIR_NAME) {
                    Ok(()) => created_staging = true,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        // Another concurrent transfer created `.dropsite-staging` first;
                        // re-verify it is a real directory (not a symlink) before opening.
                        let meta = root_dir.symlink_metadata(STAGING_DIR_NAME).map_err(|e2| {
                            TransferError::Io(format!("re-inspect .dropsite-staging failed: {e2}"))
                        })?;
                        if meta.is_symlink() || !meta.is_dir() {
                            return Err(TransferError::Io(
                                "hostile .dropsite-staging entry (symlink or non-directory)".into(),
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(TransferError::Io(format!(
                            "create restricted dir {STAGING_DIR_NAME} failed: {e}"
                        )));
                    }
                }
            }
            Err(e) => {
                return Err(TransferError::Io(format!(
                    "inspect .dropsite-staging failed: {e}"
                )));
            }
        }
        if created_staging {
            // Ensure `.dropsite-staging` is durably discoverable on startup recovery (`P1-11`).
            let _ = sync_dir_handle(&root_dir)?;
        }

        let staging_dir = root_dir
            .open_dir(STAGING_DIR_NAME)
            .map_err(|e| TransferError::Io(format!("open pinned staging dir failed: {e}")))?;
        verify_staging_dir_security(&staging_dir)?;
        let _ = crate::staging_lock::open_or_create_coord_lock_file(&staging_dir)?;

        Ok(Self {
            root_path: root.to_path_buf(),
            root_dir,
            staging_dir,
        })
    }

    pub fn root_path(&self) -> &Path { &self.root_path }
    pub fn root_dir(&self) -> &Dir { &self.root_dir }
    pub fn staging_dir(&self) -> &Dir { &self.staging_dir }
    pub fn available_bytes(&self) -> Result<u64, TransferError> { available_bytes_for_dir(&self.root_dir, &self.root_path) }
    pub fn sync_root_dir(&self) -> Result<DurabilityLevel, TransferError> { sync_dir_handle(&self.root_dir) }
    pub fn sync_staging_dir(&self) -> Result<DurabilityLevel, TransferError> { sync_dir_handle(&self.staging_dir) }

    /// Create an isolated `.dropsite-staging/<staging_key>/` directory and open `payload.part`
    /// with **exclusive creation** (`create_new(true)`, mode `0o600` on Unix) under the staging
    /// coordination lock (`.staging.lock`) so concurrent recovery can never observe an unlocked
    /// initializing directory (`P1-17`). Accounts for both persistent handles (`payload_permit`
    /// and `lock_permit`) in `ResourceBudgetManager`.
    pub fn create_staged_transfer(
        &self,
        staging_key: &str,
        payload_permit: OpenFilePermit,
        lock_permit: OpenFilePermit,
    ) -> Result<StagedTransfer, TransferError> {
        self.create_staged_transfer_with_hook(staging_key, payload_permit, lock_permit, || {})
    }

    #[doc(hidden)]
    pub fn create_staged_transfer_with_hook<F>(
        &self,
        staging_key: &str,
        payload_permit: OpenFilePermit,
        lock_permit: OpenFilePermit,
        after_dir_created_before_lock: F,
    ) -> Result<StagedTransfer, TransferError>
    where
        F: FnOnce(),
    {
        validate_staging_key(staging_key)?;
        // Hold `.staging.lock` across directory creation, liveness lock acquisition, and
        // `payload.part` creation so concurrent startup recovery blocks until `staging.lock`
        // is exclusively held (or rolls back cleanly on init failure).
        let _coord_lock = self.acquire_coord_lock()?;
        create_dir_restricted(&self.staging_dir, staging_key)?;
        let init_res = (|| -> Result<(Dir, File, File), TransferError> {
            let _ = sync_dir_handle(&self.staging_dir)?;
            after_dir_created_before_lock();
            let transfer_dir = self
                .staging_dir
                .open_dir(staging_key)
                .map_err(|e| TransferError::Io(format!("open transfer staging dir failed: {e}")))?;
            verify_staging_dir_security(&transfer_dir)?;

            let mut lock_opts = OpenOptions::new();
            lock_opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                lock_opts.mode(0o600);
            }
            let lock_file = transfer_dir
                .open_with(STAGING_LOCK_NAME, &lock_opts)
                .map_err(|e| TransferError::Io(format!("create staging lock failed: {e}")))?
                .into_std();
            lock_file
                .try_lock()
                .map_err(|e| TransferError::Io(format!("acquire staging liveness lock failed: {e}")))?;

            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let cap_file = transfer_dir
                .open_with(STAGED_PAYLOAD_NAME, &opts)
                .map_err(|e| TransferError::Io(format!("exclusive staging create failed: {e}")))?;
            Ok((transfer_dir, cap_file.into_std(), lock_file))
        })();

        match init_res {
            Ok((transfer_dir, payload_file, lock_file)) => Ok(StagedTransfer {
                staging_key: staging_key.to_owned(),
                transfer_dir,
                payload_file,
                lock_file,
                _open_permit: payload_permit,
                _lock_permit: lock_permit,
            }),
            Err(e) => {
                // Roll back partial staging directory while still holding `_coord_lock` and chain
                // any secondary rollback failure onto the primary error (`Sec 4` carry-forward).
                match crate::staging_lock::cleanup_transfer_staging_locked(
                    &self.staging_dir,
                    staging_key,
                ) {
                    Ok(()) => Err(e),
                    Err(cleanup_err) => Err(TransferError::Io(format!(
                        "{e}; staging rollback failed: {cleanup_err}"
                    ))),
                }
            }
        }
    }

    /// Open an existing regular non-symlink file inside pinned `root_dir` (used by crash recovery).
    pub fn open_finalized_file_readonly(&self, rel_name: &str) -> Result<File, TransferError> {
        let meta = self
            .root_dir
            .symlink_metadata(rel_name)
            .map_err(|e| TransferError::Io(format!("inspect finalized file failed: {e}")))?;
        if meta.is_symlink() || !meta.is_file() {
            return Err(TransferError::Io(
                "finalized candidate is a symlink or non-regular file".into(),
            ));
        }
        let f = self
            .root_dir
            .open(rel_name)
            .map_err(|e| TransferError::Io(format!("open finalized candidate failed: {e}")))?;
        Ok(f.into_std())
    }

    /// Non-authoritative hint probing the first non-existent filename candidate.
    /// Actual no-clobber safety is enforced by `finalize_candidate_atomic`.
    pub fn probe_first_free_candidate(&self, desired_name: &str) -> Result<(u32, String), TransferError> {
        for attempt in 0..=MAX_COLLISION_SUFFIXES {
            let cand = candidate_name(desired_name, attempt);
            match self.root_dir.symlink_metadata(&cand) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((attempt, cand)),
                Ok(_) => continue,
                Err(e) => return Err(TransferError::Io(format!("probe candidate failed: {e}"))),
            }
        }
        Err(TransferError::Io(format!(
            "exhausted {MAX_COLLISION_SUFFIXES} non-clobber candidates"
        )))
    }

    /// Atomically move `payload.part` directly from the pinned `transfer_dir` handle into pinned
    /// `root_dir` without traversing `.dropsite-staging` and without clobbering (`INV-FS-02`, `P1-09`).
    pub fn finalize_candidate_atomic(
        &self,
        transfer_dir: &Dir,
        dst_name: &str,
        expected_id: FileIdentity,
    ) -> Result<RenameOutcome, TransferError> {
        atomic_rename_noreplace(
            transfer_dir,
            &self.root_dir,
            STAGED_PAYLOAD_NAME,
            dst_name,
            expected_id,
        )
    }
}

pub use crate::path_guard::candidate_name;

pub(crate) fn create_dir_restricted_raw(parent: &Dir, name: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use cap_std::fs::{DirBuilder, DirBuilderExt};
        let mut b = DirBuilder::new();
        b.mode(0o700);
        parent.create_dir_with(name, &b)
    }
    #[cfg(not(unix))]
    {
        parent.create_dir(name)
    }
}

pub(crate) fn create_dir_restricted(parent: &Dir, name: &str) -> Result<(), TransferError> {
    create_dir_restricted_raw(parent, name)
        .map_err(|e| TransferError::Io(format!("create restricted dir {name} failed: {e}")))
}

pub(crate) fn validate_staging_key(key: &str) -> Result<(), TransferError> {
    if key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransferError::InvalidFileName(
            "staging key must be 32 hex chars".into(),
        ));
    }
    Ok(())
}
