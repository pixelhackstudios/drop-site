use std::fs::File;
use std::path::{Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};

use crate::platform::{
    RenameOutcome, atomic_rename_noreplace, available_bytes_for_dir, sync_dir_handle,
    verify_staging_dir_security,
};
use crate::{FileIdentity, OpenFilePermit, TransferError};

pub const STAGING_DIR_NAME: &str = ".dropsite-staging";
pub const STAGED_PAYLOAD_NAME: &str = "payload.part";
pub const MAX_COLLISION_SUFFIXES: u32 = 10_000;

/// Pinned-handle confined receive directory (`INV-FS-02`).
/// All staging, journal, finalization, directory sync, and cleanup operations execute strictly
/// relative to pinned `cap_std::fs::Dir` handles (never path-only preflight checks).
pub struct ConfinedReceiveRoot {
    root_path: PathBuf,
    root_dir: Dir,
    staging_dir: Dir,
}

/// Exclusive staged transfer directory and payload file inside `.dropsite-staging/<tid>/`.
pub struct StagedTransfer {
    pub transfer_id_hex: String,
    pub transfer_dir: Dir,
    pub payload_file: File,
    pub _open_permit: OpenFilePermit,
}

impl ConfinedReceiveRoot {
    pub fn open(root: &Path) -> Result<Self, TransferError> {
        // Verify root exists as a real directory (not a symlink) or create it safely.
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

        // Validate or create `.dropsite-staging` strictly relative to pinned `root_dir`.
        match root_dir.symlink_metadata(STAGING_DIR_NAME) {
            Ok(meta) => {
                if meta.is_symlink() || !meta.is_dir() {
                    return Err(TransferError::Io(
                        "hostile .dropsite-staging entry (symlink or non-directory)".into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                create_dir_restricted(&root_dir, STAGING_DIR_NAME)?;
            }
            Err(e) => {
                return Err(TransferError::Io(format!(
                    "inspect .dropsite-staging failed: {e}"
                )));
            }
        }

        let staging_dir = root_dir
            .open_dir(STAGING_DIR_NAME)
            .map_err(|e| TransferError::Io(format!("open pinned staging dir failed: {e}")))?;
        verify_staging_dir_security(&staging_dir)?;

        Ok(Self {
            root_path: root.to_path_buf(),
            root_dir,
            staging_dir,
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn root_dir(&self) -> &Dir {
        &self.root_dir
    }

    pub fn staging_dir(&self) -> &Dir {
        &self.staging_dir
    }

    pub fn available_bytes(&self) -> Result<u64, TransferError> {
        available_bytes_for_dir(&self.root_dir, &self.root_path)
    }

    pub fn sync_root_dir(&self) -> Result<(), TransferError> {
        sync_dir_handle(&self.root_dir)
    }

    pub fn sync_staging_dir(&self) -> Result<(), TransferError> {
        sync_dir_handle(&self.staging_dir)
    }

    /// Create an isolated `.dropsite-staging/<transfer_id_hex>/` directory and open `payload.part`
    /// with **exclusive creation** (`create_new(true)`, mode `0o600` on Unix) — never truncates
    /// existing files and rejects symlink interference.
    pub fn create_staged_transfer(
        &self,
        transfer_id_hex: &str,
        open_permit: OpenFilePermit,
    ) -> Result<StagedTransfer, TransferError> {
        validate_transfer_dir_key(transfer_id_hex)?;
        create_dir_restricted(&self.staging_dir, transfer_id_hex)?;
        let transfer_dir = self
            .staging_dir
            .open_dir(transfer_id_hex)
            .map_err(|e| TransferError::Io(format!("open transfer staging dir failed: {e}")))?;
        verify_staging_dir_security(&transfer_dir)?;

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
        let payload_file = cap_file.into_std();

        Ok(StagedTransfer {
            transfer_id_hex: transfer_id_hex.to_owned(),
            transfer_dir,
            payload_file,
            _open_permit: open_permit,
        })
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

    /// Non-authoritative hint probing the first non-existent filename candidate (`report.txt`,
    /// `report (1).txt`, ...). Actual no-clobber safety is enforced by `finalize_candidate_atomic`.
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

    /// Atomically move `.dropsite-staging/<tid>/payload.part` to `dst_name` inside `root_dir`
    /// without clobbering any existing entry. Fails closed if OS/FS lacks atomic no-clobber.
    pub fn finalize_candidate_atomic(
        &self,
        transfer_id_hex: &str,
        dst_name: &str,
        expected_id: FileIdentity,
    ) -> Result<RenameOutcome, TransferError> {
        validate_transfer_dir_key(transfer_id_hex)?;
        let staged_rel = format!("{STAGING_DIR_NAME}/{transfer_id_hex}/{STAGED_PAYLOAD_NAME}");
        atomic_rename_noreplace(
            &self.root_dir,
            &self.root_path,
            &staged_rel,
            dst_name,
            expected_id,
        )
    }

    /// Safely remove a transfer's staging directory and files strictly inside pinned `staging_dir`.
    pub fn cleanup_transfer_staging(&self, transfer_id_hex: &str) -> Result<(), TransferError> {
        validate_transfer_dir_key(transfer_id_hex)?;
        let Ok(tdir) = self.staging_dir.open_dir(transfer_id_hex) else {
            return Ok(());
        };
        for name in [STAGED_PAYLOAD_NAME, "finalize.cbor", "finalize.tmp"] {
            let _ = tdir.remove_file(name);
        }
        drop(tdir);
        let _ = self.staging_dir.remove_dir(transfer_id_hex);
        Ok(())
    }
}

pub fn candidate_name(desired: &str, idx: u32) -> String {
    if idx == 0 {
        return desired.to_owned();
    }
    match desired.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({idx}).{ext}"),
        _ => format!("{desired} ({idx})"),
    }
}

fn create_dir_restricted(parent: &Dir, name: &str) -> Result<(), TransferError> {
    #[cfg(unix)]
    {
        use cap_std::fs::{DirBuilder, DirBuilderExt};
        let mut b = DirBuilder::new();
        b.mode(0o700);
        parent
            .create_dir_with(name, &b)
            .map_err(|e| TransferError::Io(format!("create restricted dir {name} failed: {e}")))
    }
    #[cfg(not(unix))]
    {
        parent
            .create_dir(name)
            .map_err(|e| TransferError::Io(format!("create dir {name} failed: {e}")))
    }
}

fn validate_transfer_dir_key(tid: &str) -> Result<(), TransferError> {
    if tid.len() != 32 || !tid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransferError::InvalidFileName(
            "staging transfer_id key must be 32 hex chars".into(),
        ));
    }
    Ok(())
}
