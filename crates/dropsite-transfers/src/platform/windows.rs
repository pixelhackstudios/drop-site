use std::ffi::OsString;
use std::fs::File;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use cap_std::fs::{Dir, OpenOptions as CapOpenOptions, OpenOptionsExt as CapWinOpenOptionsExt};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_WRITE_THROUGH, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_RENAME_INFO_0, FILE_WRITE_DATA, FileRenameInfo, FileRenameInfoEx, FlushFileBuffers,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, SYNCHRONIZE, SetFileInformationByHandle,
};

use crate::platform::{
    DurabilityLevel, RenameOutcome, StagedFileEvidence, system_time_to_nanos,
    validate_single_component,
};
use crate::{FileIdentity, FreeSpaceProvider, OsFreeSpaceProvider, TransferError};

/// Windows handle-based staging verification, documented durability (`P1-10`), and atomic
/// no-clobber rename (`P1-09`, `P1-05`). `ConfinedReceiveRoot` opens directories without
/// `FILE_SHARE_DELETE`, preventing deletion or renaming of pinned directories.
/// Isolated `#[allow(unsafe_code)]` FFI wrappers per `SECURITY.md` §4.
pub(crate) fn verify_staging_dir_security(dir: &Dir) -> Result<(), TransferError> {
    let _ = crate::platform::windows_dir::dir_evidence_from_handle(dir)?;
    Ok(())
}

/// Unprivileged Win32/NTFS does not provide a non-administrative equivalent to POSIX
/// `fsync(dir_fd)` that guarantees parent directory index buffers survive sudden power loss.
/// Report `FileFlushedDirectorySyncUnavailable` honestly (`INV-FS-03`, `P1-10`).
pub(crate) fn sync_dir_handle(_dir: &Dir) -> Result<DurabilityLevel, TransferError> {
    Ok(DurabilityLevel::FileFlushedDirectorySyncUnavailable)
}

#[allow(unsafe_code)]
pub(crate) fn sync_file_durable_level(file: &File) -> Result<DurabilityLevel, TransferError> {
    // SAFETY: `file.as_raw_handle()` is a live Win32 file handle opened with write access.
    let ok = unsafe { FlushFileBuffers(file.as_raw_handle() as HANDLE) };
    if ok == 0 {
        return Err(TransferError::Io(format!(
            "FlushFileBuffers failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(DurabilityLevel::FileFlushedDirectorySyncUnavailable)
}

#[allow(unsafe_code)]
pub(crate) fn file_evidence_from_handle(file: &File) -> Result<StagedFileEvidence, TransferError> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a live Win32 handle and `info` is valid writable memory.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(TransferError::Io(format!(
            "GetFileInformationByHandle failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("file metadata failed: {e}")))?;
    Ok(StagedFileEvidence {
        identity: FileIdentity::Windows {
            volume_serial: info.dwVolumeSerialNumber,
            file_index_high: info.nFileIndexHigh,
            file_index_low: info.nFileIndexLow,
        },
        size: meta.len(),
        nlink: u64::from(info.nNumberOfLinks),
        mtime_nanos: system_time_to_nanos(meta.modified()),
        btime_nanos: system_time_to_nanos(meta.created()),
    })
}

#[allow(unsafe_code)]
pub(crate) fn final_path_for_dir(dir: &Dir) -> Result<PathBuf, TransferError> {
    final_path_for_raw_handle(dir.as_raw_handle() as HANDLE)
}

#[allow(unsafe_code)]
pub(crate) fn final_path_for_file(file: &File) -> Result<PathBuf, TransferError> {
    final_path_for_raw_handle(file.as_raw_handle() as HANDLE)
}

#[allow(unsafe_code)]
fn final_path_for_raw_handle(handle: HANDLE) -> Result<PathBuf, TransferError> {
    // SAFETY: Querying required buffer length with null pointer / 0 length is documented Win32 API.
    let needed =
        unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, FILE_NAME_NORMALIZED) };
    if needed == 0 {
        return Err(TransferError::Io(format!(
            "GetFinalPathNameByHandleW size query failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` has capacity `needed` UTF-16 code units matching the query above.
    let written = unsafe {
        GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, FILE_NAME_NORMALIZED)
    };
    if written == 0 || written >= needed {
        return Err(TransferError::Io(format!(
            "GetFinalPathNameByHandleW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..written as usize])))
}

/// Atomic no-clobber rename into pinned `root_dir` (`P1-05`, `P1-09`).
///
/// Win32 `SetFileInformationByHandle(FileRenameInfo / FileRenameInfoEx)` rejects a non-null
/// `FILE_RENAME_INFO.RootDirectory` handle with `ERROR_INVALID_PARAMETER` (only native
/// `NtSetInformationFile` accepts a relative `RootDirectory`). Resolve the kernel-canonical `\\?\`
/// path of pinned `root_dir` (opened without `FILE_SHARE_DELETE` so neither `root_dir` nor any
/// ancestor can be renamed or deleted while held) and append validated single-component `dst_name`
/// with `RootDirectory = NULL`.
#[allow(unsafe_code)]
pub(crate) fn execute_handle_relative_rename_noreplace(
    src_handle: &File,
    root_dir: &Dir,
    dst_name: &str,
) -> Result<RenameOutcome, TransferError> {
    validate_single_component(dst_name)?;
    let canonical_root = final_path_for_dir(root_dir)?;
    let dst_path = canonical_root.join(dst_name);
    let wide_dst: Vec<u16> = dst_path.as_os_str().encode_wide().collect();
    let name_bytes = wide_dst
        .len()
        .checked_mul(2)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| TransferError::InvalidFileName("destination path too long".into()))?;

    let header_size = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let total_size = header_size + (wide_dst.len() + 1) * 2;
    let mut backing = vec![0u64; total_size.div_ceil(8).max(8)];

    // SAFETY: `backing` is 8-byte aligned (>= align_of::<FILE_RENAME_INFO>()) and has length
    // >= `total_size` bytes. `RootDirectory = NULL` with canonical `\\?\` destination path
    // resolved from pinned `root_dir` (locked without `FILE_SHARE_DELETE`). `Flags = 0` /
    // `ReplaceIfExists = false` guarantees atomic no-clobber semantics.
    let ok = unsafe {
        let info_ptr = backing.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info_ptr).Anonymous = FILE_RENAME_INFO_0 { Flags: 0 };
        (*info_ptr).RootDirectory = std::ptr::null_mut();
        (*info_ptr).FileNameLength = name_bytes;
        let dst_name_ptr = std::ptr::addr_of_mut!((*info_ptr).FileName).cast::<u16>();
        std::ptr::copy_nonoverlapping(wide_dst.as_ptr(), dst_name_ptr, wide_dst.len());
        *dst_name_ptr.add(wide_dst.len()) = 0;

        let mut res = SetFileInformationByHandle(
            src_handle.as_raw_handle() as HANDLE,
            FileRenameInfoEx,
            info_ptr.cast::<core::ffi::c_void>(),
            total_size as u32,
        );
        if res == 0 {
            let code = std::io::Error::last_os_error()
                .raw_os_error()
                .map(|c| c as u32);
            if matches!(code, Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)) {
                (*info_ptr).Anonymous = FILE_RENAME_INFO_0 {
                    ReplaceIfExists: false,
                };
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
        return Ok(RenameOutcome::Renamed);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS) => Ok(RenameOutcome::AlreadyExists),
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => Err(
            TransferError::UnsupportedPlatform(
                "Windows filesystem does not support atomic no-clobber FileRenameInfo; refusing clobbering fallback".into(),
            ),
        ),
        _ => Err(TransferError::Io(format!(
            "SetFileInformationByHandle(FileRenameInfoEx) failed: {err}"
        ))),
    }
}

/// Atomic no-clobber file rename from pinned `transfer_dir` into pinned `root_dir` (`P1-05`, `P1-09`).
pub(crate) fn atomic_rename_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    validate_single_component(src_name)?;
    validate_single_component(dst_name)?;
    let mut src_opts = CapOpenOptions::new();
    src_opts
        .access_mode(DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_DATA)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH);
    let src_file = transfer_dir
        .open_with(src_name, &src_opts)
        .map_err(|e| TransferError::Io(format!("open staged file for rename failed: {e}")))?
        .into_std();

    let meta = src_file
        .metadata()
        .map_err(|e| TransferError::Io(format!("staged file metadata failed: {e}")))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        return Err(TransferError::Io(
            "staged file became a reparse point or non-regular file".into(),
        ));
    }
    let actual_ev = file_evidence_from_handle(&src_file)?;
    if actual_ev.identity != expected_id {
        return Err(TransferError::Io(
            "staged file identity changed before atomic rename; refusing finalize".into(),
        ));
    }

    match execute_handle_relative_rename_noreplace(&src_file, root_dir, dst_name)? {
        RenameOutcome::AlreadyExists => Ok(RenameOutcome::AlreadyExists),
        RenameOutcome::Renamed => {
            sync_file_durable_level(&src_file).map_err(|e| {
                TransferError::PostCommitFailure(format!(
                    "post-rename FlushFileBuffers failed: {e}"
                ))
            })?;
            Ok(RenameOutcome::Renamed)
        }
    }
}

pub(crate) fn atomic_rename_dir_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    crate::platform::windows_dir::atomic_rename_dir_noreplace(
        transfer_dir,
        root_dir,
        src_name,
        dst_name,
        expected_id,
    )
}

pub(crate) fn available_bytes_for_dir(_dir: &Dir, path: &Path) -> Result<u64, TransferError> {
    OsFreeSpaceProvider.available_bytes(path)
}
