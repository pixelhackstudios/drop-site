use std::fs::File;
use std::io::ErrorKind;
use std::os::windows::fs::MetadataExt;

use cap_std::fs::{Dir, OpenOptions as CapOpenOptions, OpenOptionsExt as CapWinOpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

use crate::platform::windows::file_evidence_from_handle;
use crate::platform::{OpenRwOutcome, StagedFileEvidence, validate_single_component};
use crate::{FileIdentity, TransferError};

pub(crate) fn open_child_file_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<(File, StagedFileEvidence), TransferError> {
    validate_single_component(seg)?;
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = parent
        .open_with(seg, &opts)
        .map_err(|e| {
            TransferError::UnsupportedSourceType(format!("safe child file `{seg}` rejected: {e}"))
        })?
        .into_std();
    let ev = verify_regular_file_handle(&file, seg, expected_root, require_single_link)?;
    Ok((file, ev))
}

pub(crate) fn open_child_file_rw_nofollow(
    parent: &Dir,
    seg: &str,
    create_new: bool,
    expected_root: Option<FileIdentity>,
) -> Result<OpenRwOutcome, TransferError> {
    validate_single_component(seg)?;
    let mut opts = CapOpenOptions::new();
    opts.read(true)
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if create_new {
        opts.create_new(true);
    }
    let file = match parent.open_with(seg, &opts) {
        Ok(f) => f.into_std(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(OpenRwOutcome::NotFound),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(OpenRwOutcome::AlreadyExists),
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open rw file `{seg}` failed: {e}"
            )));
        }
    };
    let _ev = verify_regular_file_handle(&file, seg, expected_root, true)
        .map_err(|e| TransferError::Io(format!("hostile entry `{seg}` rejected: {e}")))?;
    Ok(OpenRwOutcome::Opened(file))
}

pub(crate) fn open_child_file_create_new_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<(File, StagedFileEvidence), TransferError> {
    validate_single_component(seg)?;
    let mut opts = CapOpenOptions::new();
    opts.write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = parent
        .open_with(seg, &opts)
        .map_err(|e| TransferError::Io(format!("exclusive create `{seg}` failed: {e}")))?
        .into_std();
    let ev = verify_regular_file_handle(&file, seg, expected_root, false).map_err(|e| {
        TransferError::Io(format!("created entry `{seg}` failed verification: {e}"))
    })?;
    Ok((file, ev))
}

pub(crate) fn remove_non_dir_or_reparse_entry(
    parent: &Dir,
    seg: &str,
) -> Result<(), TransferError> {
    validate_single_component(seg)?;
    let mut opts = CapOpenOptions::new();
    opts.access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let is_dir_reparse = match parent.open_with(seg, &opts) {
        Ok(f) => {
            let std_f = f.into_std();
            let attrs = std_f
                .metadata()
                .map_err(|e| TransferError::Io(format!("stat `{seg}` failed: {e}")))?
                .file_attributes();
            (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => false,
    };
    if is_dir_reparse {
        match parent.remove_dir(seg) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(TransferError::Io(format!(
                "remove reparse dir `{seg}` failed: {e}"
            ))),
        }
    } else {
        match parent.remove_file(seg) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(TransferError::Io(format!("unlink `{seg}` failed: {e}"))),
        }
    }
}

fn verify_regular_file_handle(
    file: &File,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<StagedFileEvidence, TransferError> {
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("metadata `{seg}` failed: {e}")))?;
    let attrs = meta.file_attributes();
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(TransferError::UnsupportedSourceType(format!(
            "entry `{seg}` is a reparse point or directory"
        )));
    }
    let ev = file_evidence_from_handle(file)?;
    check_same_volume(ev.identity, expected_root, seg)?;
    if require_single_link && ev.nlink != 1 {
        return Err(TransferError::UnsupportedSourceType(format!(
            "hardlinked file `{seg}` rejected (nlink={})",
            ev.nlink
        )));
    }
    Ok(ev)
}

pub(crate) fn check_same_volume(
    actual: FileIdentity,
    expected_root: Option<FileIdentity>,
    seg: &str,
) -> Result<(), TransferError> {
    if let (
        Some(FileIdentity::Windows {
            volume_serial: root_vol,
            ..
        }),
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
