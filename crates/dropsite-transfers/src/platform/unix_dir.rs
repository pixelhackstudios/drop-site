use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_std::fs::Dir;
use rustix::fs::{CWD, FileType, Mode, OFlags, fcntl_getfl, fcntl_setfl, fstat, openat};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::platform::{
    OpenChildDirOutcome, OpenRwOutcome, StagedFileEvidence, system_time_to_nanos,
    validate_single_component,
};
use crate::{FileIdentity, TransferError};

/// Zero-`unsafe` Unix (`linux` + `macos`) handle-relative directory & file traversal (`P1-02`, `P1-05`).
/// Every descent step executes strictly via `openat(parent_fd, single_seg, O_NOFOLLOW | ...)`,
/// enforcing cross-device (`st_dev`) mount-boundary rejection (note: same-device bind mounts share
/// `st_dev` and are prevented from cycling via directory inode tracking), non-symlink/non-FIFO checks,
/// and `nlink == 1` where required.
pub(crate) fn open_source_root_dir(
    path: &Path,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        TransferError::UnsupportedSourceType(format!("safe dir root open rejected: {e}"))
    })?;
    let file = File::from(fd);
    let ev = evidence_from_dir_file(&file)?;
    verify_dir_path_identity(path, ev.identity)?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_receive_root_dir(
    path: &Path,
) -> Result<(Dir, StagedFileEvidence), TransferError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::Io(format!("open confined receive_dir failed: {e}")))?;
    let file = File::from(fd);
    let ev = evidence_from_dir_file(&file)?;
    verify_dir_path_identity(path, ev.identity)
        .map_err(|e| TransferError::Io(format!("receive_dir identity verification failed: {e}")))?;
    Ok((Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_dir_nofollow_classified(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<OpenChildDirOutcome, TransferError> {
    validate_single_component(seg)?;
    let fd = match openat(
        parent,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(OpenChildDirOutcome::NotFound),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Ok(OpenChildDirOutcome::NotDirectoryOrLink(
                "entry is a symlink or non-directory".into(),
            ));
        }
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open child dir `{seg}` failed: {e}"
            )));
        }
    };
    let file = File::from(fd);
    let ev = evidence_from_dir_file(&file)?;
    check_same_device(ev.identity, expected_root, seg)?;
    Ok(OpenChildDirOutcome::Opened(Dir::from_std_file(file), ev))
}

pub(crate) fn open_child_file_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<(File, StagedFileEvidence), TransferError> {
    validate_single_component(seg)?;
    let fd = openat(
        parent,
        seg,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        TransferError::UnsupportedSourceType(format!("safe child file `{seg}` rejected: {e}"))
    })?;
    let st = fstat(&fd).map_err(|e| TransferError::Io(format!("fstat `{seg}` failed: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TransferError::UnsupportedSourceType(format!(
            "entry `{seg}` is not a regular file (special files and FIFOs forbidden)"
        )));
    }
    let file = File::from(fd);
    clear_nonblock(&file);
    let ev = regular_file_evidence(&file, seg, expected_root, require_single_link)?;
    Ok((file, ev))
}

pub(crate) fn open_child_file_rw_nofollow(
    parent: &Dir,
    seg: &str,
    create_new: bool,
    expected_root: Option<FileIdentity>,
) -> Result<OpenRwOutcome, TransferError> {
    validate_single_component(seg)?;
    let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mode = if create_new {
        flags |= OFlags::CREATE | OFlags::EXCL;
        Mode::from_raw_mode(0o600)
    } else {
        Mode::empty()
    };
    let fd = match openat(parent, seg, flags, mode) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(OpenRwOutcome::NotFound),
        Err(Errno::EXIST) => return Ok(OpenRwOutcome::AlreadyExists),
        Err(Errno::LOOP) => {
            return Err(TransferError::Io(format!(
                "hostile symlink entry `{seg}` rejected"
            )));
        }
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open rw file `{seg}` failed: {e}"
            )));
        }
    };
    let st = fstat(&fd).map_err(|e| TransferError::Io(format!("fstat `{seg}` failed: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TransferError::Io(format!(
            "hostile non-regular entry `{seg}` rejected"
        )));
    }
    let euid = geteuid().as_raw();
    if st.st_uid != euid {
        return Err(TransferError::Io(format!(
            "entry `{seg}` owner mismatch (uid {} != euid {euid})",
            st.st_uid
        )));
    }
    let file = File::from(fd);
    clear_nonblock(&file);
    let _ev = regular_file_evidence(&file, seg, expected_root, true)?;
    Ok(OpenRwOutcome::Opened(file))
}

pub(crate) fn open_child_file_create_new_nofollow(
    parent: &Dir,
    seg: &str,
    expected_root: Option<FileIdentity>,
) -> Result<(File, StagedFileEvidence), TransferError> {
    validate_single_component(seg)?;
    let fd = openat(
        parent,
        seg,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| TransferError::Io(format!("exclusive create `{seg}` failed: {e}")))?;
    let st = fstat(&fd).map_err(|e| TransferError::Io(format!("fstat `{seg}` failed: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TransferError::Io(format!(
            "newly created entry `{seg}` is not a regular file"
        )));
    }
    let file = File::from(fd);
    let ev = regular_file_evidence(&file, seg, expected_root, false)?;
    Ok((file, ev))
}

pub(crate) fn remove_non_dir_or_reparse_entry(
    parent: &Dir,
    seg: &str,
) -> Result<(), TransferError> {
    validate_single_component(seg)?;
    match parent.remove_file(seg) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TransferError::Io(format!("unlink `{seg}` failed: {e}"))),
    }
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

fn clear_nonblock(file: &File) {
    if let Ok(cur) = fcntl_getfl(file) {
        let _ = fcntl_setfl(file, cur - OFlags::NONBLOCK);
    }
}

fn regular_file_evidence(
    file: &File,
    seg: &str,
    expected_root: Option<FileIdentity>,
    require_single_link: bool,
) -> Result<StagedFileEvidence, TransferError> {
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
            "hardlinked file `{seg}` rejected (nlink={})",
            meta.nlink()
        )));
    }
    Ok(StagedFileEvidence {
        identity,
        size: meta.len(),
        nlink: meta.nlink(),
        mtime_nanos: system_time_to_nanos(meta.modified()),
        btime_nanos: system_time_to_nanos(meta.created()),
    })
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
            "cross-device entry `{seg}` rejected (dev {dev} != root dev {root_dev})"
        )));
    }
    Ok(())
}
