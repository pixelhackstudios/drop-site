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

pub(crate) fn system_time_to_nanos(t: std::io::Result<SystemTime>) -> Option<i128> {
    let st = t.ok()?;
    match st.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_nanos() as i128),
        Err(e) => Some(-(e.duration().as_nanos() as i128)),
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(windows)]
use windows as imp;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    use super::*;

    pub(crate) fn verify_staging_dir_security(_dir: &Dir) -> Result<(), TransferError> {
        Err(TransferError::UnsupportedPlatform("staging verification unsupported".into()))
    }
    pub(crate) fn sync_dir_handle(_dir: &Dir) -> Result<DurabilityLevel, TransferError> {
        Err(TransferError::UnsupportedPlatform("directory sync unsupported".into()))
    }
    pub(crate) fn sync_file_durable(file: &File) -> Result<(), TransferError> {
        file.sync_all().map_err(|e| TransferError::Io(format!("sync_all failed: {e}")))
    }
    pub(crate) fn file_evidence_from_handle(_file: &File) -> Result<StagedFileEvidence, TransferError> {
        Err(TransferError::UnsupportedPlatform("file identity unsupported".into()))
    }
    pub(crate) fn atomic_rename_noreplace(
        _transfer_dir: &Dir,
        _root_dir: &Dir,
        _src_name: &str,
        _dst_name: &str,
        _expected_id: FileIdentity,
    ) -> Result<RenameOutcome, TransferError> {
        Err(TransferError::UnsupportedPlatform("atomic no-clobber rename unsupported".into()))
    }
    pub(crate) fn available_bytes_for_dir(_dir: &Dir, _path: &Path) -> Result<u64, TransferError> {
        Err(TransferError::UnsupportedPlatform("free space query unsupported".into()))
    }
}

pub(crate) fn verify_staging_dir_security(dir: &Dir) -> Result<(), TransferError> {
    imp::verify_staging_dir_security(dir)
}

pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<DurabilityLevel, TransferError> {
    imp::sync_dir_handle(dir)
}

pub(crate) fn sync_file_durable(file: &File) -> Result<(), TransferError> {
    imp::sync_file_durable(file)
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

pub(crate) fn available_bytes_for_dir(dir: &Dir, path: &Path) -> Result<u64, TransferError> {
    imp::available_bytes_for_dir(dir, path)
}
