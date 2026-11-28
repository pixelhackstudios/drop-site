use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_std::fs::Dir;
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, fstatvfs, openat};
use rustix::process::geteuid;

use crate::platform::{DurabilityLevel, RenameOutcome, StagedFileEvidence, system_time_to_nanos};
use crate::{FileIdentity, TransferError};

fn verify_entry_identity(
    dir: &Dir,
    name: &str,
    expected_id: FileIdentity,
) -> Result<(), TransferError> {
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::Io(format!("verify confined entry `{name}` failed: {e}")))?;
    let st = fstat(&fd).map_err(|e| TransferError::Io(format!("fstat `{name}` failed: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TransferError::Io(format!(
            "confined entry `{name}` is not a regular file"
        )));
    }
    #[allow(clippy::unnecessary_cast)]
    let actual = FileIdentity::Unix {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    };
    if actual != expected_id {
        return Err(TransferError::Io(format!(
            "staged file identity mismatch on `{name}` (refusing substituted payload)"
        )));
    }
    Ok(())
}

/// macOS confinement, ownership/mode verification, `F_FULLFSYNC`, and `renameatx_np(RENAME_EXCL)`.
/// Isolated `#[allow(unsafe_code)]` FFI wrappers per `SECURITY.md` §4.
pub(crate) fn verify_staging_dir_security(dir: &Dir) -> Result<(), TransferError> {
    let st = fstat(dir).map_err(|e| TransferError::Io(format!("fstat staging dir failed: {e}")))?;
    let euid = geteuid().as_raw();
    if st.st_uid != euid {
        return Err(TransferError::Io(format!(
            "staging directory owner mismatch (uid {} != euid {euid})",
            st.st_uid
        )));
    }
    let perm = st.st_mode & 0o777;
    if (perm & 0o022) != 0 {
        fchmod(dir, Mode::from_raw_mode(0o700))
            .map_err(|e| TransferError::Io(format!("fchmod staging dir 0700 failed: {e}")))?;
    }
    Ok(())
}

#[allow(unsafe_code)]
fn fullfsync_fd(fd: std::os::fd::RawFd) -> Result<bool, TransferError> {
    // SAFETY: `fd` is an open, borrowed file descriptor owned by the live `Dir`/`File` handle;
    // `F_FULLFSYNC` takes no pointer arguments and flushes disk write caches on macOS APFS/HFS+.
    let rc = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) {
        // SAFETY: `fd` is a valid live file descriptor.
        if unsafe { libc::fsync(fd) } == 0 {
            // Honest durability reporting (`Rev 2 Plan §6.2`): fallback fsync lacks APFS barrier.
            return Ok(false);
        }
        return Err(TransferError::Io(format!(
            "macOS fsync fallback failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Err(TransferError::Io(format!(
        "macOS F_FULLFSYNC failed: {err}"
    )))
}

pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<DurabilityLevel, TransferError> {
    if fullfsync_fd(dir.as_raw_fd())? {
        Ok(DurabilityLevel::FullDirectoryAndFileSync)
    } else {
        Ok(DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier)
    }
}

pub(crate) fn sync_file_durable_level(file: &File) -> Result<DurabilityLevel, TransferError> {
    if fullfsync_fd(file.as_raw_fd())? {
        Ok(DurabilityLevel::FullDirectoryAndFileSync)
    } else {
        Ok(DurabilityLevel::DirectoryAndFileSyncedWithoutFullBarrier)
    }
}

pub(crate) fn file_evidence_from_handle(file: &File) -> Result<StagedFileEvidence, TransferError> {
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("fstat file identity failed: {e}")))?;
    Ok(StagedFileEvidence {
        identity: FileIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        size: meta.len(),
        nlink: meta.nlink(),
        mtime_nanos: system_time_to_nanos(meta.modified()),
        btime_nanos: system_time_to_nanos(meta.created()),
    })
}

/// Directly rename `src_name` from pinned `transfer_dir` FD into pinned `root_dir` FD using
/// `renameatx_np(RENAME_EXCL)`, verifying exact `expected_id` both before and after rename.
#[allow(unsafe_code)]
pub(crate) fn atomic_rename_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    verify_entry_identity(transfer_dir, src_name, expected_id)?;
    let src_c = CString::new(src_name)
        .map_err(|_| TransferError::InvalidFileName("NUL in staged path".into()))?;
    let dst_c = CString::new(dst_name)
        .map_err(|_| TransferError::InvalidFileName("NUL in destination path".into()))?;
    let src_fd = transfer_dir.as_raw_fd();
    let dst_fd = root_dir.as_raw_fd();

    // SAFETY: `src_fd` and `dst_fd` are live directory FDs (`cap_std::fs::Dir`), and
    // `src_c`/`dst_c` are NUL-terminated C strings. `RENAME_EXCL` enforces atomic no-clobber.
    let rc = unsafe {
        libc::renameatx_np(
            src_fd,
            src_c.as_ptr(),
            dst_fd,
            dst_c.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        // P1-14: Commit boundary crossed! Post-rename verification failure MUST preserve recovery evidence.
        verify_entry_identity(root_dir, dst_name, expected_id).map_err(|e| {
            TransferError::PostCommitFailure(format!(
                "post-rename identity verification failed: {e}"
            ))
        })?;
        return Ok(RenameOutcome::Renamed);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EEXIST) => Ok(RenameOutcome::AlreadyExists),
        Some(libc::ENOTSUP | libc::ENOSYS | libc::EINVAL) => Err(
            TransferError::UnsupportedPlatform(
                "filesystem does not support macOS renameatx_np(RENAME_EXCL); refusing clobbering fallback".into(),
            ),
        ),
        _ => Err(TransferError::Io(format!("renameatx_np(RENAME_EXCL) failed: {err}"))),
    }
}

fn verify_dir_entry_identity(
    dir: &Dir,
    name: &str,
    expected_id: FileIdentity,
) -> Result<(), TransferError> {
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::Io(format!("verify confined dir `{name}` failed: {e}")))?;
    let st =
        fstat(&fd).map_err(|e| TransferError::Io(format!("fstat dir `{name}` failed: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(TransferError::Io(format!(
            "confined entry `{name}` is not a directory"
        )));
    }
    #[allow(clippy::unnecessary_cast)]
    let actual = FileIdentity::Unix {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    };
    if actual != expected_id {
        return Err(TransferError::Io(format!(
            "staged directory identity mismatch on `{name}`"
        )));
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn atomic_rename_dir_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    verify_dir_entry_identity(transfer_dir, src_name, expected_id)?;
    let src_c = CString::new(src_name)
        .map_err(|_| TransferError::InvalidFileName("NUL in staged dir path".into()))?;
    let dst_c = CString::new(dst_name)
        .map_err(|_| TransferError::InvalidFileName("NUL in destination dir path".into()))?;
    // SAFETY: `transfer_dir`/`root_dir` are live directory FDs; `RENAME_EXCL` enforces atomic no-clobber.
    let rc = unsafe {
        libc::renameatx_np(
            transfer_dir.as_raw_fd(),
            src_c.as_ptr(),
            root_dir.as_raw_fd(),
            dst_c.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        verify_dir_entry_identity(root_dir, dst_name, expected_id).map_err(|e| {
            TransferError::PostCommitFailure(format!(
                "post-rename directory identity verification failed: {e}"
            ))
        })?;
        return Ok(RenameOutcome::Renamed);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EEXIST) => Ok(RenameOutcome::AlreadyExists),
        Some(libc::ENOTSUP | libc::ENOSYS | libc::EINVAL) => {
            Err(TransferError::UnsupportedPlatform(
                "filesystem does not support macOS renameatx_np(RENAME_EXCL) for directories"
                    .into(),
            ))
        }
        _ => Err(TransferError::Io(format!(
            "renameatx_np(RENAME_EXCL) dir failed: {err}"
        ))),
    }
}

pub(crate) fn available_bytes_for_dir(dir: &Dir, _path: &Path) -> Result<u64, TransferError> {
    let stat = fstatvfs(dir).map_err(|e| TransferError::Io(format!("fstatvfs failed: {e}")))?;
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    #[allow(clippy::unnecessary_cast)]
    Ok((stat.f_bavail as u64).saturating_mul(frsize as u64))
}
