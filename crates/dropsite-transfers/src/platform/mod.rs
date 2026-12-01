use std::fs::File;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use cap_std::fs::Dir;
use dropsite_protocol::CompletionDurability;
use serde::{Deserialize, Serialize};

use crate::{FileIdentity, TransferError};

/// Honest, OS-backed durability level achieved during finalization (`INV-FS-03`, `PROTOCOL.md` §5.2).
/// Single canonical type shared with `dropsite-protocol::CompletionDurability` (`P1-16`).
pub type DurabilityLevel = CompletionDurability;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameOutcome {
    Renamed,
    AlreadyExists,
}

pub(crate) enum OpenRwOutcome {
    Opened(File),
    NotFound,
    AlreadyExists,
}

pub(crate) enum OpenChildDirOutcome {
    Opened(Dir, StagedFileEvidence),
    NotFound,
    NotDirectoryOrLink(String),
}

/// Persistent kernel metadata recorded before atomic rename to defend crash recovery against
/// recycled filesystem identities (`INV-FS-04`, `P1-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedFileEvidence {
    pub identity: FileIdentity,
    pub size: u64,
    pub nlink: u64,
    pub mtime_nanos: Option<i128>,
    pub btime_nanos: Option<i128>,
}

pub(crate) fn validate_single_component(seg: &str) -> Result<(), TransferError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
    {
        return Err(TransferError::InvalidFileName(format!(
            "invalid single path component `{seg}`"
        )));
    }
    Ok(())
}

pub(crate) fn system_time_to_nanos(t: std::io::Result<SystemTime>) -> Option<i128> {
    let st = t.ok()?;
    match st.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_nanos() as i128),
        Err(e) => Some(-(e.duration().as_nanos() as i128)),
    }
}

fn durability_rank(d: DurabilityLevel) -> u8 {
    match d {
        DurabilityLevel::FullDirectoryAndFileSync => 2,
        DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier => 1,
        DurabilityLevel::FileFlushedDirectorySyncUnavailable => 0,
    }
}

pub(crate) fn combine_durability(a: DurabilityLevel, b: DurabilityLevel) -> DurabilityLevel {
    if durability_rank(a) <= durability_rank(b) {
        a
    } else {
        b
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) mod linux_source_identity;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) mod macos_source_identity;
#[cfg(unix)]
mod unix_dir;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_dir;
#[cfg(windows)]
mod windows_file;
#[cfg(windows)]
pub(crate) mod windows_source_identity;

#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(windows)]
use windows as imp;

#[cfg(unix)]
use unix_dir as dir_imp;
#[cfg(windows)]
use windows_dir as dir_imp;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    use super::*;

    pub(crate) fn verify_staging_dir_security(_dir: &Dir) -> Result<(), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "staging verification unsupported".into(),
        ))
    }
    pub(crate) fn sync_dir_handle(_dir: &Dir) -> Result<DurabilityLevel, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "directory sync unsupported".into(),
        ))
    }
    pub(crate) fn sync_file_durable_level(file: &File) -> Result<DurabilityLevel, TransferError> {
        file.sync_all()
            .map_err(|e| TransferError::Io(format!("sync_all failed: {e}")))?;
        Ok(DurabilityLevel::FileFlushedDirectorySyncUnavailable)
    }
    pub(crate) fn file_evidence_from_handle(
        _file: &File,
    ) -> Result<StagedFileEvidence, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "file identity unsupported".into(),
        ))
    }
    pub(crate) fn atomic_rename_noreplace(
        _transfer_dir: &Dir,
        _root_dir: &Dir,
        _src_name: &str,
        _dst_name: &str,
        _expected_id: FileIdentity,
    ) -> Result<RenameOutcome, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "atomic no-clobber rename unsupported".into(),
        ))
    }
    pub(crate) fn atomic_rename_dir_noreplace(
        _transfer_dir: &Dir,
        _root_dir: &Dir,
        _src_name: &str,
        _dst_name: &str,
        _expected_id: FileIdentity,
    ) -> Result<RenameOutcome, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "atomic directory rename unsupported".into(),
        ))
    }
    pub(crate) fn available_bytes_for_dir(_dir: &Dir, _path: &Path) -> Result<u64, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "free space query unsupported".into(),
        ))
    }
}

#[cfg(not(any(unix, windows)))]
mod dir_imp {
    use super::*;

    pub(crate) fn open_source_root_dir(
        _path: &Path,
    ) -> Result<(Dir, StagedFileEvidence), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "handle-relative dir traversal unsupported".into(),
        ))
    }
    pub(crate) fn open_receive_root_dir(
        _path: &Path,
    ) -> Result<(Dir, StagedFileEvidence), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "receive root confinement unsupported".into(),
        ))
    }
    pub(crate) fn open_child_dir_nofollow_classified(
        _parent: &Dir,
        _seg: &str,
        _expected_root: Option<FileIdentity>,
    ) -> Result<OpenChildDirOutcome, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "handle-relative dir traversal unsupported".into(),
        ))
    }
    pub(crate) fn open_child_file_nofollow(
        _parent: &Dir,
        _seg: &str,
        _expected_root: Option<FileIdentity>,
        _require_single_link: bool,
    ) -> Result<(File, StagedFileEvidence), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "handle-relative file open unsupported".into(),
        ))
    }
    pub(crate) fn open_child_file_rw_nofollow(
        _parent: &Dir,
        _seg: &str,
        _create_new: bool,
        _expected_root: Option<FileIdentity>,
    ) -> Result<OpenRwOutcome, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "handle-relative rw file open unsupported".into(),
        ))
    }
    pub(crate) fn open_child_file_create_new_nofollow(
        _parent: &Dir,
        _seg: &str,
        _expected_root: Option<FileIdentity>,
    ) -> Result<(File, StagedFileEvidence), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "handle-relative exclusive create unsupported".into(),
        ))
    }
    pub(crate) fn remove_non_dir_or_reparse_entry(
        _parent: &Dir,
        _seg: &str,
    ) -> Result<(), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "confined entry unlink unsupported".into(),
        ))
    }
    pub(crate) fn verify_dir_path_identity(
        _path: &Path,
        _expected: FileIdentity,
    ) -> Result<(), TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "dir identity verification unsupported".into(),
        ))
    }
    pub(crate) fn dir_evidence_from_handle(
        _dir: &Dir,
    ) -> Result<StagedFileEvidence, TransferError> {
        Err(TransferError::UnsupportedPlatform(
            "dir evidence query unsupported".into(),
        ))
    }
}

pub(crate) fn verify_staging_dir_security(dir: &Dir) -> Result<(), TransferError> {
    imp::verify_staging_dir_security(dir)
}
pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<DurabilityLevel, TransferError> {
    imp::sync_dir_handle(dir)
}
pub(crate) fn sync_file_durable_level(file: &File) -> Result<DurabilityLevel, TransferError> {
    imp::sync_file_durable_level(file)
}
pub fn file_evidence_from_handle(file: &File) -> Result<StagedFileEvidence, TransferError> {
    imp::file_evidence_from_handle(file)
}
pub(crate) fn atomic_rename_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    imp::atomic_rename_noreplace(transfer_dir, root_dir, src_name, dst_name, expected_id)
}
pub(crate) fn atomic_rename_dir_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    imp::atomic_rename_dir_noreplace(transfer_dir, root_dir, src_name, dst_name, expected_id)
}
pub(crate) fn available_bytes_for_dir(dir: &Dir, path: &Path) -> Result<u64, TransferError> {
    imp::available_bytes_for_dir(dir, path)
}
pub(crate) fn open_source_root_dir(
    path: &Path,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    dir_imp::open_source_root_dir(path)
}
pub(crate) fn open_receive_root_dir(
    path: &Path,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    dir_imp::open_receive_root_dir(path)
}
pub(crate) fn open_child_dir_nofollow_classified(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<OpenChildDirOutcome, TransferError> {
    dir_imp::open_child_dir_nofollow_classified(parent, seg, expected_root)
}
pub(crate) fn open_child_dir_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    match dir_imp::open_child_dir_nofollow_classified(parent, seg, expected_root)? {
        OpenChildDirOutcome::Opened(d, ev) => Ok((d, ev)),
        OpenChildDirOutcome::NotFound => Err(TransferError::UnsupportedSourceType(format!(
            "safe child dir `{seg}` not found"
        ))),
        OpenChildDirOutcome::NotDirectoryOrLink(detail) => {
            Err(TransferError::UnsupportedSourceType(format!(
                "safe child dir `{seg}` rejected: {detail}"
            )))
        }
    }
}
pub(crate) fn open_child_file_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<(File, StagedFileEvidence), TransferError> {
    dir_imp::open_child_file_nofollow(parent, seg, expected_root, require_single_link)
}
pub(crate) fn open_child_file_rw_nofollow(
    parent: &Dir,
    seg: &str,
    create_new: bool,
    expected_root: Option<FileIdentity>,
) -> Result<OpenRwOutcome, TransferError> {
    dir_imp::open_child_file_rw_nofollow(parent, seg, create_new, expected_root)
}
pub(crate) fn open_child_file_create_new_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<(File, StagedFileEvidence), TransferError> {
    dir_imp::open_child_file_create_new_nofollow(parent, seg, expected_root)
}
pub(crate) fn remove_non_dir_or_reparse_entry(
    parent: &Dir,
    seg: &str,
) -> Result<(), TransferError> {
    dir_imp::remove_non_dir_or_reparse_entry(parent, seg)
}
pub(crate) fn verify_dir_path_identity(
    path: &Path,
    expected: FileIdentity,
) -> Result<(), TransferError> {
    dir_imp::verify_dir_path_identity(path, expected)
}
pub(crate) fn dir_evidence_from_handle(dir: &Dir) -> Result<StagedFileEvidence, TransferError> {
    dir_imp::dir_evidence_from_handle(dir)
}
