use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_std::fs::Dir;
use rustix::fs::{Mode, fchmod, fstat, fstatvfs};
use rustix::process::geteuid;

use crate::platform::RenameOutcome;
use crate::{FileIdentity, TransferError};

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
fn fullfsync_fd(fd: std::os::fd::RawFd) -> Result<(), TransferError> {
    // SAFETY: `fd` is an open, borrowed file descriptor owned by the live `Dir`/`File` handle;
    // `F_FULLFSYNC` takes no pointer arguments and flushes disk write caches on macOS APFS/HFS+.
    let rc = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    // On non-APFS volumes (e.g. tmpfs/NFS) where F_FULLFSYNC returns ENOTSUP/EINVAL, fall back to fsync.
    if matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) {
        // SAFETY: `fd` is a valid live file descriptor.
        if unsafe { libc::fsync(fd) } == 0 {
            return Ok(());
        }
        return Err(TransferError::Io(format!(
            "macOS fsync fallback failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Err(TransferError::Io(format!("macOS F_FULLFSYNC failed: {err}")))
}

pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<(), TransferError> {
    fullfsync_fd(dir.as_raw_fd())
}

pub(crate) fn sync_file_durable(file: &File) -> Result<(), TransferError> {
    fullfsync_fd(file.as_raw_fd())
}

pub(crate) fn file_identity_from_handle(file: &File) -> Result<FileIdentity, TransferError> {
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("fstat file identity failed: {e}")))?;
    Ok(FileIdentity::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[allow(unsafe_code)]
pub(crate) fn atomic_rename_noreplace(
    root_dir: &Dir,
    _root_path: &Path,
    src_rel: &str,
    dst_rel: &str,
    _expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    let src_c = CString::new(src_rel)
        .map_err(|_| TransferError::InvalidFileName("NUL in staged path".into()))?;
    let dst_c = CString::new(dst_rel)
        .map_err(|_| TransferError::InvalidFileName("NUL in destination path".into()))?;
    let fd = root_dir.as_raw_fd();

    // SAFETY: `fd` is a live directory FD (`cap_std::fs::Dir`), and `src_c`/`dst_c` are valid
    // NUL-terminated C strings. `RENAME_EXCL` guarantees atomic no-clobber on macOS.
    let rc = unsafe { libc::renameatx_np(fd, src_c.as_ptr(), fd, dst_c.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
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
