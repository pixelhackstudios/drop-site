use std::fs::{File, OpenOptions as StdOpenOptions};
use std::io::ErrorKind;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt as StdWinOpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use cap_std::fs::{Dir, OpenOptions as CapOpenOptions, OpenOptionsExt as CapWinOpenOptionsExt};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    GetFileInformationByHandle, SYNCHRONIZE,
};

use crate::platform::windows::{
    execute_handle_relative_rename_noreplace, file_evidence_from_handle, final_path_for_dir,
    final_path_for_file,
};
use crate::platform::{
    OpenChildDirOutcome, RenameOutcome, StagedFileEvidence, validate_single_component,
};
use crate::{FileIdentity, TransferError};

pub(crate) use crate::platform::windows_file::{
    check_same_volume, open_child_file_create_new_nofollow, open_child_file_nofollow,
    open_child_file_rw_nofollow, remove_non_dir_or_reparse_entry,
};

/// Windows handle-relative directory traversal & atomic publication (`P1-02`, `P1-05`).
pub(crate) fn open_source_root_dir(
    path: &Path,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    // Omitting FILE_SHARE_DELETE pins the source root against rename/deletion at the kernel level.
    let file = StdOpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| {
            TransferError::UnsupportedSourceType(format!("safe dir root open rejected: {e}"))
        })?;
    let ev = verify_dir_file_and_evidence(&file, None, "<root>")?;
    Ok((Dir::from_std_file(file), ev))
}

/// Pin receive root directory without `FILE_SHARE_DELETE`, rejecting junctions/reparse points and
/// granting add/traverse rights required for handle-relative `FILE_RENAME_INFO.RootDirectory`.
pub(crate) fn open_receive_root_dir(
    path: &Path,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    let file = StdOpenOptions::new()
        .access_mode(
            FILE_LIST_DIRECTORY
                | FILE_ADD_FILE
                | FILE_ADD_SUBDIRECTORY
                | FILE_TRAVERSE
                | FILE_READ_ATTRIBUTES
                | SYNCHRONIZE,
        )
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| TransferError::Io(format!("open confined receive_dir failed: {e}")))?;
    let ev = verify_dir_file_and_evidence(&file, None, "<receive_root>")
        .map_err(|e| TransferError::Io(format!("receive_dir confinement rejected: {e}")))?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_dir_nofollow_classified(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<OpenChildDirOutcome, TransferError> {
    validate_single_component(seg)?;
    let mut opts = CapOpenOptions::new();
    opts.read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let file = match parent.open_with(seg, &opts) {
        Ok(f) => f.into_std(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(OpenChildDirOutcome::NotFound),
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open child dir `{seg}` failed: {e}"
            )));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("dir metadata `{seg}` failed: {e}")))?;
    let attrs = meta.file_attributes();
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Ok(OpenChildDirOutcome::NotDirectoryOrLink(format!(
            "entry `{seg}` is a reparse point/junction or non-directory"
        )));
    }
    let mut ev = file_evidence_from_handle(&file)?;
    ev.size = 0;
    check_same_volume(ev.identity, expected_root, seg)?;
    Ok(OpenChildDirOutcome::Opened(Dir::from_std_file(file), ev))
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

/// Handle-relative atomic no-clobber directory rename on Windows (`P1-05`):
/// opens `src_name` directly from pinned `transfer_dir`, renames via `RootDirectory = root_dir`
/// with single-component `dst_name`, verifies exclusive handle identity + final path, and re-opens
/// `dst_name` handle-relatively from `root_dir`.
pub(crate) fn atomic_rename_dir_noreplace(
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
        .access_mode(DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES)
        .share_mode(0)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
        );
    let src_handle = transfer_dir
        .open_with(src_name, &src_opts)
        .map_err(|e| TransferError::Io(format!("open staged dir for rename failed: {e}")))?
        .into_std();
    let pre_ev = verify_dir_file_and_evidence(&src_handle, None, src_name)?;
    if pre_ev.identity != expected_id {
        return Err(TransferError::Io(
            "staged directory identity changed before rename".into(),
        ));
    }

    match execute_handle_relative_rename_noreplace(&src_handle, root_dir, dst_name)? {
        RenameOutcome::AlreadyExists => Ok(RenameOutcome::AlreadyExists),
        RenameOutcome::Renamed => {
            let expected_dst_path = final_path_for_dir(root_dir)
                .map(|p| p.join(dst_name))
                .map_err(|e| {
                    TransferError::PostCommitFailure(format!("post-rename root path failed: {e}"))
                })?;
            let live_ev =
                verify_dir_file_and_evidence(&src_handle, None, dst_name).map_err(|e| {
                    TransferError::PostCommitFailure(format!("post-rename dir verify failed: {e}"))
                })?;
            let live_path = final_path_for_file(&src_handle).map_err(|e| {
                TransferError::PostCommitFailure(format!("post-rename path verify failed: {e}"))
            })?;
            if live_ev.identity != expected_id
                || !live_path
                    .as_os_str()
                    .eq_ignore_ascii_case(expected_dst_path.as_os_str())
            {
                return Err(TransferError::PostCommitFailure(
                    "post-rename exclusive handle identity or final path mismatch".into(),
                ));
            }
            drop(src_handle);

            let mut probe_opts = CapOpenOptions::new();
            probe_opts
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            let probe = root_dir
                .open_with(dst_name, &probe_opts)
                .map_err(|e| {
                    TransferError::PostCommitFailure(format!("post-rename reopen failed: {e}"))
                })?
                .into_std();
            let reopened_ev =
                verify_dir_file_and_evidence(&probe, None, dst_name).map_err(|e| {
                    TransferError::PostCommitFailure(format!(
                        "post-rename reopen verify failed: {e}"
                    ))
                })?;
            if reopened_ev.identity != expected_id {
                return Err(TransferError::PostCommitFailure(
                    "post-rename reopened destination identity mismatch".into(),
                ));
            }
            Ok(RenameOutcome::Renamed)
        }
    }
}

pub(crate) fn verify_dir_file_and_evidence(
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
