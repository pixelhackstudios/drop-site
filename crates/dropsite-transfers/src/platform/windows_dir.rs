use std::fs::{File, OpenOptions as StdOpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt as StdWinOpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use cap_std::fs::{Dir, OpenOptions as CapOpenOptions, OpenOptionsExt as CapWinOpenOptionsExt};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_RENAME_INFO_0,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileRenameInfo, FileRenameInfoEx,
    GetFileInformationByHandle, SYNCHRONIZE, SetFileInformationByHandle,
};

use crate::platform::windows::{file_evidence_from_handle, final_path_for_dir, final_path_for_file};
use crate::platform::{RenameOutcome, StagedFileEvidence};
use crate::{FileIdentity, TransferError};

/// Windows handle-relative directory & file traversal (`P1-02`, verified against `cap-primitives 4.0.3`):
/// `cap_std::fs::Dir::open_with` invokes `CreateFileAtW` -> `NtCreateFile(RootDirectory = parent_handle,
/// FILE_OPEN_REPARSE_POINT)` with zero pathname reconstruction.
pub(crate) fn open_source_root_dir(path: &Path) -> Result<(Dir, StagedFileEvidence), TransferError> {
    // Omitting FILE_SHARE_DELETE pins the source root against rename/deletion at the kernel level.
    let file = StdOpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| TransferError::UnsupportedSourceType(format!("safe dir root open rejected: {e}")))?;
    let ev = verify_dir_file_and_evidence(&file, None, "<root>")?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_dir_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    let mut opts = CapOpenOptions::new();
    opts.read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let file = parent
        .open_with(seg, &opts)
        .map_err(|e| TransferError::UnsupportedSourceType(format!("safe child dir `{seg}` rejected: {e}")))?
        .into_std();
    let ev = verify_dir_file_and_evidence(&file, expected_root, seg)?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_file_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<(File, StagedFileEvidence), TransferError> {
    let mut opts = CapOpenOptions::new();
    opts.read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = parent
        .open_with(seg, &opts)
        .map_err(|e| TransferError::UnsupportedSourceType(format!("safe child file `{seg}` rejected: {e}")))?
        .into_std();
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("metadata `{seg}` failed: {e}")))?;
    let attrs = meta.file_attributes();
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(TransferError::UnsupportedSourceType(format!(
            "entry `{seg}` is a reparse point or directory"
        )));
    }
    let ev = file_evidence_from_handle(&file)?;
    check_same_volume(ev.identity, expected_root, seg)?;
    if require_single_link && ev.nlink != 1 {
        return Err(TransferError::UnsupportedSourceType(format!(
            "hardlinked source file `{seg}` rejected (nlink={})",
            ev.nlink
        )));
    }
    Ok((file, ev))
}

pub(crate) fn verify_dir_path_identity(
    path: &Path,
    expected: FileIdentity,
) -> Result<(), TransferError> {
    let probe = StdOpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| TransferError::SourceMutated(format!("source directory disappeared: {e}")))?;
    let ev = verify_dir_file_and_evidence(&probe, None, "<root>")
        .map_err(|e| TransferError::SourceMutated(e.to_string()))?;
    if ev.identity != expected {
        return Err(TransferError::SourceMutated(
            "source directory replaced (file index changed)".into(),
        ));
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn dir_evidence_from_handle(dir: &Dir) -> Result<StagedFileEvidence, TransferError> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `dir.as_raw_handle()` is a live Win32 directory handle and `info` is valid writable memory.
    let ok = unsafe { GetFileInformationByHandle(dir.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(TransferError::Io(format!(
            "GetFileInformationByHandle(dir) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
    {
        return Err(TransferError::UnsupportedSourceType(
            "directory handle is a reparse point or non-directory".into(),
        ));
    }
    let meta = dir
        .dir_metadata()
        .map_err(|e| TransferError::Io(format!("dir_metadata failed: {e}")))?;
    Ok(StagedFileEvidence {
        identity: FileIdentity::Windows {
            volume_serial: info.dwVolumeSerialNumber,
            file_index_high: info.nFileIndexHigh,
            file_index_low: info.nFileIndexLow,
        },
        size: 0,
        nlink: u64::from(info.nNumberOfLinks),
        mtime_nanos: crate::platform::system_time_to_nanos(meta.modified().map(|t| t.into_std())),
        btime_nanos: crate::platform::system_time_to_nanos(meta.created().map(|t| t.into_std())),
    })
}

/// Atomic no-clobber directory rename on Windows with exclusive-handle post-rename verification
/// sequence (`Rev 2 Plan §6.2`): verifies `GetFileInformationByHandle` AND `GetFinalPathNameByHandleW`
/// while holding the `share_mode(0)` handle, then re-opens `dst_name` read-attributes-only.
#[allow(unsafe_code)]
pub(crate) fn atomic_rename_dir_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    let canonical_transfer = final_path_for_dir(transfer_dir)?;
    let canonical_root = final_path_for_dir(root_dir)?;
    let src_path = canonical_transfer.join(src_name);
    let src_handle = StdOpenOptions::new()
        .access_mode(DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH)
        .open(&src_path)
        .map_err(|e| TransferError::Io(format!("open staged dir for rename failed: {e}")))?;
    let pre_ev = verify_dir_file_and_evidence(&src_handle, None, src_name)?;
    if pre_ev.identity != expected_id {
        return Err(TransferError::Io("staged directory identity changed before rename".into()));
    }

    let dst_path = canonical_root.join(dst_name);
    let wide_dst: Vec<u16> = dst_path.as_os_str().encode_wide().collect();
    let name_bytes = wide_dst
        .len()
        .checked_mul(2)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| TransferError::InvalidFileName("destination dir path too long".into()))?;
    let header_size = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let total_size = header_size + (wide_dst.len() + 1) * 2;
    let mut backing = vec![0u64; total_size.div_ceil(8).max(8)];

    // SAFETY: 8-byte aligned buffer >= `total_size` bytes; `Flags = 0` / `ReplaceIfExists = false`.
    let ok = unsafe {
        let info_ptr = backing.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info_ptr).Anonymous = FILE_RENAME_INFO_0 { Flags: 0 };
        (*info_ptr).RootDirectory = std::ptr::null_mut();
        (*info_ptr).FileNameLength = name_bytes;
        let dst_ptr = std::ptr::addr_of_mut!((*info_ptr).FileName).cast::<u16>();
        std::ptr::copy_nonoverlapping(wide_dst.as_ptr(), dst_ptr, wide_dst.len());
        *dst_ptr.add(wide_dst.len()) = 0;

        let mut res = SetFileInformationByHandle(
            src_handle.as_raw_handle() as HANDLE,
            FileRenameInfoEx,
            info_ptr.cast::<core::ffi::c_void>(),
            total_size as u32,
        );
        if res == 0 {
            let code = std::io::Error::last_os_error().raw_os_error().map(|c| c as u32);
            if matches!(code, Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)) {
                (*info_ptr).Anonymous = FILE_RENAME_INFO_0 { ReplaceIfExists: false };
                res = SetFileInformationByHandle(
                    src_handle.as_raw_handle() as HANDLE,
                    FileRenameInfo,
                    info_ptr.cast::<core::ffi::c_void>(),
                    total_size as u32,
                );
            }
        }
        res
    };
    if ok != 0 {
        // Exclusive-handle post-rename verification sequence (`PostCommitFailure` on any error).
        let live_ev = verify_dir_file_and_evidence(&src_handle, None, dst_name)
            .map_err(|e| TransferError::PostCommitFailure(format!("post-rename dir verify failed: {e}")))?;
        let live_path = final_path_for_file(&src_handle)
            .map_err(|e| TransferError::PostCommitFailure(format!("post-rename path verify failed: {e}")))?;
        if live_ev.identity != expected_id || !live_path.as_os_str().eq_ignore_ascii_case(dst_path.as_os_str()) {
            return Err(TransferError::PostCommitFailure(
                "post-rename exclusive handle identity or final path mismatch".into(),
            ));
        }
        drop(src_handle);
        let probe = StdOpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&dst_path)
            .map_err(|e| TransferError::PostCommitFailure(format!("post-rename reopen failed: {e}")))?;
        let reopened_ev = verify_dir_file_and_evidence(&probe, None, dst_name)
            .map_err(|e| TransferError::PostCommitFailure(format!("post-rename reopen verify failed: {e}")))?;
        if reopened_ev.identity != expected_id {
            return Err(TransferError::PostCommitFailure(
                "post-rename reopened destination identity mismatch".into(),
            ));
        }
        return Ok(RenameOutcome::Renamed);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS) => Ok(RenameOutcome::AlreadyExists),
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => Err(TransferError::UnsupportedPlatform(
            "Windows filesystem does not support atomic no-clobber directory rename".into(),
        )),
        _ => Err(TransferError::Io(format!("SetFileInformationByHandle(dir) failed: {err}"))),
    }
}

fn verify_dir_file_and_evidence(
    file: &File,
    expected_root: Option<FileIdentity>,
    seg: &str,
) -> Result<StagedFileEvidence, TransferError> {
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("dir metadata `{seg}` failed: {e}")))?;
    let attrs = meta.file_attributes();
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(TransferError::UnsupportedSourceType(format!(
            "entry `{seg}` is a reparse point/junction or non-directory"
        )));
    }
    let mut ev = file_evidence_from_handle(file)?;
    ev.size = 0;
    check_same_volume(ev.identity, expected_root, seg)?;
    Ok(ev)
}

fn check_same_volume(
    actual: FileIdentity,
    expected_root: Option<FileIdentity>,
    seg: &str,
) -> Result<(), TransferError> {
    if let (
        Some(FileIdentity::Windows { volume_serial: root_vol, .. }),
        FileIdentity::Windows { volume_serial, .. },
    ) = (expected_root, actual)
        && volume_serial != root_vol
    {
        return Err(TransferError::UnsupportedSourceType(format!(
            "cross-volume entry `{seg}` rejected ({volume_serial} != {root_vol})"
        )));
    }
    Ok(())
}
