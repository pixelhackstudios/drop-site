use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_std::fs::Dir;
use rustix::fs::{CWD, FileType, Mode, OFlags, fcntl_getfl, fcntl_setfl, fstat, openat};

use crate::platform::{StagedFileEvidence, system_time_to_nanos};
use crate::{FileIdentity, TransferError};

/// Zero-`unsafe` Unix (`linux` + `macos`) handle-relative directory & file traversal (`P1-02`).
/// Every descent step executes strictly via `openat(parent_fd, single_seg, O_NOFOLLOW | ...)`,
/// enforcing mount-point device boundaries, non-symlink/non-FIFO checks, and `nlink == 1`.
pub(crate) fn open_source_root_dir(path: &Path) -> Result<(Dir, StagedFileEvidence), TransferError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::UnsupportedSourceType(format!("safe dir root open rejected: {e}")))?;
    let file = File::from(fd);
    let ev = evidence_from_dir_file(&file)?;
    verify_dir_path_identity(path, ev.identity)?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_dir_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    let fd = openat(
        parent,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::UnsupportedSourceType(format!("safe child dir `{seg}` rejected: {e}")))?;
    let file = File::from(fd);
    let ev = evidence_from_dir_file(&file)?;
    check_same_device(ev.identity, expected_root, seg)?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_file_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<(File, StagedFileEvidence), TransferError> {
    let fd = openat(
        parent,
        seg,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::UnsupportedSourceType(format!("safe child file `{seg}` rejected: {e}")))?;
    let st = fstat(&fd).map_err(|e| TransferError::Io(format!("fstat `{seg}` failed: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TransferError::UnsupportedSourceType(format!(
            "entry `{seg}` is not a regular file (special files and FIFOs forbidden)"
        )));
    }
    let file = File::from(fd);
    if let Ok(cur) = fcntl_getfl(&file) {
        let _ = fcntl_setfl(&file, cur - OFlags::NONBLOCK);
    }
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("metadata `{seg}` failed: {e}")))?;
    let identity = FileIdentity::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    };
    check_same_device(identity, expected_root, seg)?;
    if require_single_link && meta.nlink() != 1 {
        return Err(TransferError::UnsupportedSourceType(format!(
            "hardlinked source file `{seg}` rejected (nlink={})",
            meta.nlink()
        )));
    }
    let ev = StagedFileEvidence {
        identity,
        size: meta.len(),
        nlink: meta.nlink(),
        mtime_nanos: system_time_to_nanos(meta.modified()),
        btime_nanos: system_time_to_nanos(meta.created()),
    };
    Ok((file, ev))
}

pub(crate) fn verify_dir_path_identity(
    path: &Path,
    expected: FileIdentity,
) -> Result<(), TransferError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| TransferError::SourceMutated(format!("source directory disappeared: {e}")))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
        return Err(TransferError::SourceMutated(
            "source directory replaced with symlink or non-directory".into(),
        ));
    }
    let actual = FileIdentity::Unix {
        dev: lmeta.dev(),
        ino: lmeta.ino(),
    };
    if actual != expected {
        return Err(TransferError::SourceMutated(
            "source directory replaced (inode changed)".into(),
        ));
    }
    Ok(())
}

pub(crate) fn dir_evidence_from_handle(dir: &Dir) -> Result<StagedFileEvidence, TransferError> {
    let fd = openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::Io(format!("reopen directory handle for metadata failed: {e}")))?;
    let file = File::from(fd);
    evidence_from_dir_file(&file)
}

fn evidence_from_dir_file(file: &File) -> Result<StagedFileEvidence, TransferError> {
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("fstat directory failed: {e}")))?;
    if !meta.is_dir() {
        return Err(TransferError::UnsupportedSourceType(
            "expected directory handle".into(),
        ));
    }
    Ok(StagedFileEvidence {
        identity: FileIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        size: 0,
        nlink: meta.nlink(),
        mtime_nanos: system_time_to_nanos(meta.modified()),
        btime_nanos: system_time_to_nanos(meta.created()),
    })
}

fn check_same_device(
    actual: FileIdentity,
    expected_root: Option<FileIdentity>,
    seg: &str,
) -> Result<(), TransferError> {
    if let (Some(FileIdentity::Unix { dev: root_dev, .. }), FileIdentity::Unix { dev, .. }) =
        (expected_root, actual)
        && dev != root_dev
    {
        return Err(TransferError::UnsupportedSourceType(format!(
            "cross-mount entry `{seg}` rejected (dev {dev} != root dev {root_dev})"
        )));
    }
    Ok(())
}
