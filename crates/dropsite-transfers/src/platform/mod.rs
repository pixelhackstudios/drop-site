use std::fs::File;
use std::path::Path;

use cap_std::fs::Dir;

use crate::{FileIdentity, TransferError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameOutcome {
    Renamed,
    AlreadyExists,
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
    pub(crate) fn sync_dir_handle(_dir: &Dir) -> Result<(), TransferError> {
        Err(TransferError::UnsupportedPlatform("directory sync unsupported".into()))
    }
    pub(crate) fn sync_file_durable(file: &File) -> Result<(), TransferError> {
        file.sync_all().map_err(|e| TransferError::Io(format!("sync_all failed: {e}")))
    }
    pub(crate) fn file_identity_from_handle(_file: &File) -> Result<FileIdentity, TransferError> {
        Err(TransferError::UnsupportedPlatform("file identity unsupported".into()))
    }
    pub(crate) fn atomic_rename_noreplace(
        _root_dir: &Dir,
        _root_path: &Path,
        _src_rel: &str,
        _dst_rel: &str,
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

pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<(), TransferError> {
    imp::sync_dir_handle(dir)
}

pub(crate) fn sync_file_durable(file: &File) -> Result<(), TransferError> {
    imp::sync_file_durable(file)
}

pub(crate) fn file_identity_from_handle(file: &File) -> Result<FileIdentity, TransferError> {
    imp::file_identity_from_handle(file)
}

pub(crate) fn atomic_rename_noreplace(
    root_dir: &Dir,
    root_path: &Path,
    src_rel: &str,
    dst_rel: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    imp::atomic_rename_noreplace(root_dir, root_path, src_rel, dst_rel, expected_id)
}

pub(crate) fn available_bytes_for_dir(dir: &Dir, path: &Path) -> Result<u64, TransferError> {
    imp::available_bytes_for_dir(dir, path)
}
