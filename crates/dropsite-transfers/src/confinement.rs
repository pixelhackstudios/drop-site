use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cap_std::fs::Dir;

use crate::budget_config::PERSISTENT_RECEIVE_ROOT_HANDLES;
use crate::confined_remove::EmergencyCleanupAllowance;
use crate::platform::{
    DurabilityLevel, OpenRwOutcome, RenameOutcome, atomic_rename_noreplace,
    available_bytes_for_dir, open_child_dir_nofollow, open_child_file_create_new_nofollow,
    open_child_file_nofollow, open_child_file_rw_nofollow, open_receive_root_dir, sync_dir_handle,
    verify_staging_dir_security,
};
use crate::{FileIdentity, OpenFilePermit, TransferError};

pub const STAGING_DIR_NAME: &str = ".dropsite-staging";
pub const STAGED_PAYLOAD_NAME: &str = "payload.part";
pub const STAGING_LOCK_NAME: &str = "staging.lock";
pub const STAGING_COORD_LOCK_NAME: &str = ".staging.lock";
pub const MAX_COLLISION_SUFFIXES: u32 = 10_000;

/// Pinned-handle confined receive directory (`INV-FS-02`, `P1-05`).
/// All staging, journal, finalization, directory sync, and cleanup operations execute strictly
/// relative to pinned `cap_std::fs::Dir` handles with no-follow and identity verification.
pub struct ConfinedReceiveRoot {
    root_path: PathBuf,
    root_dir: Dir,
    root_identity: FileIdentity,
    staging_dir: Dir,
    staging_identity: FileIdentity,
    cleanup_allowance: EmergencyCleanupAllowance,
    /// In-process serializer acquired BEFORE opening `.staging.lock` so concurrent local threads
    /// waiting on the coordination lock hold zero extra OS file descriptors (`P1-02`).
    coord_mutex: Mutex<()>,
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
                return Err(TransferError::Io(format!(
                    "inspect receive_dir failed: {e}"
                )));
            }
        }

        let (root_dir, root_ev) = open_receive_root_dir(root)?;

        let mut created_staging = false;
        match create_dir_restricted_raw(&root_dir, STAGING_DIR_NAME) {
            Ok(()) => created_staging = true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(TransferError::Io(format!(
                    "create restricted dir {STAGING_DIR_NAME} failed: {e}"
                )));
            }
        }
        if created_staging {
            // Ensure `.dropsite-staging` is durably discoverable on startup recovery (`P1-11`).
            let _ = sync_dir_handle(&root_dir)?;
        }

        let (staging_dir, staging_ev) = open_child_dir_nofollow(
            &root_dir,
            STAGING_DIR_NAME,
            Some(root_ev.identity),
        )
        .map_err(|e| {
            TransferError::Io(format!(
                "hostile .dropsite-staging entry (symlink, reparse point, or non-directory): {e}"
            ))
        })?;
        verify_staging_dir_security(&staging_dir)?;
        let _ =
            crate::staging_lock::open_or_create_coord_lock_file(&staging_dir, staging_ev.identity)?;

        Ok(Self {
            root_path: root.to_path_buf(),
            root_dir,
            root_identity: root_ev.identity,
            staging_dir,
            staging_identity: staging_ev.identity,
            cleanup_allowance: EmergencyCleanupAllowance::default(),
            coord_mutex: Mutex::new(()),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }
    pub fn root_dir(&self) -> &Dir {
        &self.root_dir
    }
    pub fn root_identity(&self) -> FileIdentity {
        self.root_identity
    }
    pub fn staging_dir(&self) -> &Dir {
        &self.staging_dir
    }
    pub fn staging_identity(&self) -> FileIdentity {
        self.staging_identity
    }
    pub(crate) fn cleanup_allowance(&self) -> &EmergencyCleanupAllowance {
        &self.cleanup_allowance
    }
    pub(crate) fn coord_mutex(&self) -> &Mutex<()> {
        &self.coord_mutex
    }
    /// Persistent OS directory handles retained by this root (`root_dir` + `staging_dir`).
    pub fn persistent_handle_count(&self) -> usize {
        PERSISTENT_RECEIVE_ROOT_HANDLES
    }
    pub fn active_cleanup_handles(&self) -> usize {
        self.cleanup_allowance.active_handles()
    }
    pub fn peak_cleanup_handles(&self) -> usize {
        self.cleanup_allowance.peak_handles()
    }
    pub fn emergency_cleanup_handle_allowance(&self) -> usize {
        self.cleanup_allowance.max_handles()
    }
    pub fn available_bytes(&self) -> Result<u64, TransferError> {
        available_bytes_for_dir(&self.root_dir, &self.root_path)
    }
    pub fn sync_root_dir(&self) -> Result<DurabilityLevel, TransferError> {
        sync_dir_handle(&self.root_dir)
    }
    pub fn sync_staging_dir(&self) -> Result<DurabilityLevel, TransferError> {
        sync_dir_handle(&self.staging_dir)
    }

    /// Create an isolated `.dropsite-staging/<staging_key>/` directory and open `payload.part`
    /// with **exclusive creation** (`create_new(true)`, mode `0o600` on Unix) under the staging
    /// coordination lock (`.staging.lock`) so concurrent recovery can never observe an unlocked
    /// initializing directory (`P1-17`).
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
        let _coord_lock = self.acquire_coord_lock()?;
        create_dir_restricted(&self.staging_dir, staging_key)?;
        let init_res = (|| -> Result<(Dir, File, File), TransferError> {
            let _ = sync_dir_handle(&self.staging_dir)?;
            after_dir_created_before_lock();
            let (transfer_dir, _) = open_child_dir_nofollow(
                &self.staging_dir,
                staging_key,
                Some(self.staging_identity),
            )
            .map_err(|e| TransferError::Io(format!("open transfer staging dir failed: {e}")))?;
            verify_staging_dir_security(&transfer_dir)?;

            let lock_file = match open_child_file_rw_nofollow(
                &transfer_dir,
                STAGING_LOCK_NAME,
                true,
                Some(self.staging_identity),
            )? {
                OpenRwOutcome::Opened(f) => f,
                OpenRwOutcome::AlreadyExists | OpenRwOutcome::NotFound => {
                    return Err(TransferError::Io(
                        "create staging lock failed: unexpected entry state".into(),
                    ));
                }
            };
            lock_file.try_lock().map_err(|e| {
                TransferError::Io(format!("acquire staging liveness lock failed: {e}"))
            })?;

            let (payload_file, _) = open_child_file_create_new_nofollow(
                &transfer_dir,
                STAGED_PAYLOAD_NAME,
                Some(self.staging_identity),
            )
            .map_err(|e| TransferError::Io(format!("exclusive staging create failed: {e}")))?;
            Ok((transfer_dir, payload_file, lock_file))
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
                let op = self.cleanup_allowance.enter_op();
                let _coord_p = op.acquire_handle();
                match crate::staging_lock::cleanup_transfer_staging_locked(
                    &self.staging_dir,
                    self.staging_identity,
                    staging_key,
                    &op,
                ) {
                    Ok(()) => Err(e),
                    Err(cleanup_err) => Err(TransferError::Io(format!(
                        "{e}; staging rollback failed: {cleanup_err}"
                    ))),
                }
            }
        }
    }

    /// Open an existing regular non-symlink file inside pinned `root_dir` strictly handle-relatively
    /// with `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` (used by crash recovery, `P1-05`).
    pub fn open_finalized_file_readonly(&self, rel_name: &str) -> Result<File, TransferError> {
        let (file, _) =
            open_child_file_nofollow(&self.root_dir, rel_name, Some(self.root_identity), false)
                .map_err(|e| {
                    TransferError::Io(format!("open finalized candidate `{rel_name}` failed: {e}"))
                })?;
        Ok(file)
    }

    /// Non-authoritative hint probing the first non-existent filename candidate.
    /// Actual no-clobber safety is enforced by `finalize_candidate_atomic`.
    pub fn probe_first_free_candidate(
        &self,
        desired_name: &str,
    ) -> Result<(u32, String), TransferError> {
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
