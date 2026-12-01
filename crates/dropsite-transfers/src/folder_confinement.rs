use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::Dir;

use crate::confinement::{ConfinedReceiveRoot, STAGING_LOCK_NAME, create_dir_restricted};
use crate::folder_manifest::BudgetedFolderManifest;
use crate::platform::{
    DurabilityLevel, OpenRwOutcome, combine_durability, open_child_dir_nofollow,
    open_child_file_create_new_nofollow, open_child_file_rw_nofollow, sync_dir_handle,
    verify_staging_dir_security,
};
use crate::source_dir_pin::DirHandleCache;
use crate::{FileIdentity, OpenFilePermit, ResourceBudgetManager, TransferError, ValidatedRelPath};

pub use crate::folder_recovery_manifest::persist_recovery_manifest;

pub const STAGED_FOLDER_TREE_NAME: &str = "payload-tree";
pub const STAGED_MANIFEST_NAME: &str = "manifest.cbor";
pub const STAGED_MANIFEST_TMP_NAME: &str = "manifest.tmp";

/// Exclusive staged folder transfer directory, `payload-tree/` root handle, and kernel liveness
/// lock (`staging.lock`) inside `.dropsite-staging/<staging_key>/`.
/// Accounts for ALL THREE retained OS handles (`transfer_dir`, `tree_dir`, `lock_file`) (`P1-06`).
pub struct StagedFolderTransfer {
    pub staging_key: String,
    pub transfer_dir: Dir,
    pub tree_dir: Dir,
    pub tree_identity: FileIdentity,
    pub lock_file: File,
    pub(crate) resume_payload_active: AtomicBool,
    pub _transfer_dir_permit: OpenFilePermit,
    pub _tree_dir_permit: OpenFilePermit,
    pub _lock_permit: OpenFilePermit,
}

impl ConfinedReceiveRoot {
    /// Create `.dropsite-staging/<staging_key>/`, `staging.lock`, and `payload-tree/` under
    /// `.staging.lock`, chaining any rollback error onto the primary error (`P1-05`, `P1-06`).
    pub fn create_staged_folder_transfer(
        &self,
        staging_key: &str,
        transfer_dir_permit: OpenFilePermit,
        tree_dir_permit: OpenFilePermit,
        lock_permit: OpenFilePermit,
    ) -> Result<StagedFolderTransfer, TransferError> {
        self.create_staged_folder_transfer_with_hook(
            staging_key,
            transfer_dir_permit,
            tree_dir_permit,
            lock_permit,
            || {},
        )
    }

    #[doc(hidden)]
    pub fn create_staged_folder_transfer_with_hook<F>(
        &self,
        staging_key: &str,
        transfer_dir_permit: OpenFilePermit,
        tree_dir_permit: OpenFilePermit,
        lock_permit: OpenFilePermit,
        after_dir_created_before_lock: F,
    ) -> Result<StagedFolderTransfer, TransferError>
    where
        F: FnOnce(),
    {
        crate::resume_ownership::validate_folder_staging_key(staging_key)?;
        let _coord_lock = self.acquire_coord_lock()?;
        create_dir_restricted(self.staging_dir(), staging_key)?;
        let init_res = (|| -> Result<(Dir, Dir, FileIdentity, File), TransferError> {
            let _ = sync_dir_handle(self.staging_dir())?;
            after_dir_created_before_lock();
            let (transfer_dir, _) = open_child_dir_nofollow(
                self.staging_dir(),
                staging_key,
                Some(self.staging_identity()),
            )
            .map_err(|e| TransferError::Io(format!("open folder staging dir failed: {e}")))?;
            verify_staging_dir_security(&transfer_dir)?;

            let lock_file = match open_child_file_rw_nofollow(
                &transfer_dir,
                STAGING_LOCK_NAME,
                true,
                Some(self.staging_identity()),
            )? {
                OpenRwOutcome::Opened(f) => f,
                OpenRwOutcome::AlreadyExists | OpenRwOutcome::NotFound => {
                    return Err(TransferError::Io(
                        "create folder staging lock failed: unexpected entry state".into(),
                    ));
                }
            };
            lock_file.try_lock().map_err(|e| {
                TransferError::Io(format!("acquire folder staging lock failed: {e}"))
            })?;

            create_dir_restricted(&transfer_dir, STAGED_FOLDER_TREE_NAME)?;
            let (tree_dir, tree_ev) = open_child_dir_nofollow(
                &transfer_dir,
                STAGED_FOLDER_TREE_NAME,
                Some(self.staging_identity()),
            )
            .map_err(|e| TransferError::Io(format!("open payload-tree dir failed: {e}")))?;
            verify_staging_dir_security(&tree_dir)?;
            Ok((transfer_dir, tree_dir, tree_ev.identity, lock_file))
        })();

        match init_res {
            Ok((transfer_dir, tree_dir, tree_identity, lock_file)) => Ok(StagedFolderTransfer {
                staging_key: staging_key.to_owned(),
                transfer_dir,
                tree_dir,
                tree_identity,
                lock_file,
                resume_payload_active: AtomicBool::new(false),
                _transfer_dir_permit: transfer_dir_permit,
                _tree_dir_permit: tree_dir_permit,
                _lock_permit: lock_permit,
            }),
            Err(e) => {
                let op = self.cleanup_allowance().enter_op();
                let _coord_p = op.acquire_handle();
                match crate::staging_lock::cleanup_transfer_staging_locked(
                    self.staging_dir(),
                    self.staging_identity(),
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

    /// Non-authoritative hint probing the first free directory candidate (`candidate_dir_name`).
    pub fn probe_first_free_dir_candidate(
        &self,
        desired_name: &str,
    ) -> Result<(u32, String), TransferError> {
        for attempt in 0..=crate::confinement::MAX_COLLISION_SUFFIXES {
            let cand = crate::path_guard::candidate_dir_name(desired_name, attempt);
            match self.root_dir().symlink_metadata(&cand) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((attempt, cand)),
                Ok(_) => continue,
                Err(e) => {
                    return Err(TransferError::Io(format!(
                        "probe dir candidate failed: {e}"
                    )));
                }
            }
        }
        Err(TransferError::Io(
            "exhausted non-clobber directory candidates".into(),
        ))
    }

    /// Atomically move staged folder `src_name` from pinned `transfer_dir` into pinned `root_dir`.
    pub fn finalize_dir_candidate_atomic(
        &self,
        transfer_dir: &Dir,
        src_name: &str,
        dst_name: &str,
        expected_id: crate::FileIdentity,
    ) -> Result<crate::RenameOutcome, TransferError> {
        crate::platform::atomic_rename_dir_noreplace(
            transfer_dir,
            self.root_dir(),
            src_name,
            dst_name,
            expected_id,
        )
    }
}

impl StagedFolderTransfer {
    /// Create every canonical directory in `manifest.dirs()` exclusively (`create_dir` failing on
    /// `AlreadyExists` — mandatory OS-collision second line of defense alongside Unicode D145).
    pub fn create_manifest_dirs<F>(
        &self,
        manifest: &BudgetedFolderManifest,
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<(), TransferError>
    where
        F: FnMut(u64),
    {
        let mut cache = DirHandleCache::new();
        for (idx, rel) in manifest.dirs().iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(TransferError::Cancelled);
            }
            let parent_dir = match rel.parent() {
                None => &self.tree_dir,
                Some(p) => {
                    let parent_rel = ValidatedRelPath::parse(p, budgets.config().max_folder_depth)?;
                    cache.get_or_open(p, || {
                        open_staged_subdir(&self.tree_dir, &parent_rel, self.tree_identity, budgets)
                    })?
                }
            };
            create_dir_restricted(parent_dir, rel.file_name()).map_err(|e| {
                TransferError::InvalidFileName(format!(
                    "exclusive staged dir create failed for `{}` (possible OS-specific collision): {e}",
                    rel.display_escaped()
                ))
            })?;
            on_progress((idx + 1) as u64);
        }
        Ok(())
    }

    pub(crate) fn sync_manifest_dirs(
        &self,
        manifest: &BudgetedFolderManifest,
        budgets: &ResourceBudgetManager,
        cancel: &AtomicBool,
        mut on_progress: impl FnMut(u64),
    ) -> Result<DurabilityLevel, TransferError> {
        let mut durability = DurabilityLevel::FullDirectoryAndFileSync;
        for (index, dir) in manifest.dirs().iter().rev().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                return Err(TransferError::Cancelled);
            }
            let (sub, _sub_permit) =
                open_staged_subdir(&self.tree_dir, dir, self.tree_identity, budgets)?;
            let _sync_permit = budgets.try_acquire_open_file()?;
            durability = combine_durability(durability, sync_dir_handle(&sub)?);
            drop(sub);
            drop((_sync_permit, _sub_permit));
            on_progress(index as u64 + 1);
        }
        let tree_durability = {
            let _sync_permit = budgets.try_acquire_open_file()?;
            sync_dir_handle(&self.tree_dir)?
        };
        on_progress(manifest.dirs().len() as u64 + 1);
        Ok(combine_durability(durability, tree_durability))
    }

    /// Exclusively create (`create_new(true)`, no-follow, mode `0o600` on Unix) a staged regular
    /// file inside `payload-tree/`, using `dir_cache` so retained open dir handles stays `<= 1`.
    pub fn create_staged_file_exclusive(
        &self,
        rel_path: &ValidatedRelPath,
        dir_cache: &mut DirHandleCache,
        budgets: &ResourceBudgetManager,
    ) -> Result<(File, OpenFilePermit), TransferError> {
        let parent_dir = match rel_path.parent() {
            None => &self.tree_dir,
            Some(p) => {
                let parent_rel = ValidatedRelPath::parse(p, budgets.config().max_folder_depth)?;
                dir_cache.get_or_open(p, || {
                    open_staged_subdir(&self.tree_dir, &parent_rel, self.tree_identity, budgets)
                })?
            }
        };
        let file_permit = budgets.try_acquire_open_file()?;
        let (file, _) = open_child_file_create_new_nofollow(
            parent_dir,
            rel_path.file_name(),
            Some(self.tree_identity),
        )
        .map_err(|e| {
            TransferError::Io(format!(
                "exclusive staged file create failed for `{}`: {e}",
                rel_path.display_escaped()
            ))
        })?;
        Ok((file, file_permit))
    }

    /// Two-phase non-blocking cleanup for an aborted pre-commit folder transfer.
    pub fn cleanup(self, root: &ConfinedReceiveRoot) -> Result<(), TransferError> {
        let Self {
            staging_key,
            transfer_dir,
            tree_dir,
            tree_identity: _,
            lock_file,
            resume_payload_active: _,
            _transfer_dir_permit,
            _tree_dir_permit,
            _lock_permit,
        } = self;
        drop(tree_dir);
        drop(_tree_dir_permit);
        let res = root.cleanup_owned_folder_staging(&staging_key, transfer_dir, lock_file);
        drop(_transfer_dir_permit);
        drop(_lock_permit);
        res
    }
}

/// Strictly no-follow, handle-relative, budget-accounted descent inside `payload-tree/` (`P1-05`, `P1-06`).
pub(crate) fn open_staged_subdir(
    tree_dir: &Dir,
    rel_dir: &ValidatedRelPath,
    expected_root: FileIdentity,
    budgets: &ResourceBudgetManager,
) -> Result<(Dir, OpenFilePermit), TransferError> {
    let mut cur: Option<(Dir, OpenFilePermit)> = None;
    for seg in rel_dir.segments() {
        let next_permit = budgets.try_acquire_open_file()?;
        let parent = cur.as_ref().map_or(tree_dir, |(d, _)| d);
        let (next, _) = open_child_dir_nofollow(parent, seg, Some(expected_root))
            .map_err(|e| TransferError::Io(format!("open staged subdir `{seg}` failed: {e}")))?;
        cur = Some((next, next_permit));
    }
    cur.ok_or_else(|| TransferError::InvalidFileName("empty staged subdir path".into()))
}
