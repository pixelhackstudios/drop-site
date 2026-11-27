use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_std::fs::Dir;
use rustix::fs::{Mode, OFlags, RenameFlags, fchmod, fstat, fstatvfs, fsync, openat, renameat_with};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::platform::RenameOutcome;
use crate::{FileIdentity, TransferError};

/// Re-open a pinned `cap_std::fs::Dir` (`O_PATH` on Linux) as a regular `O_RDONLY | O_DIRECTORY`
/// handle via `openat(dir, ".")` so `fsync` and `fchmod` succeed without path-based TOCTOU.
fn reopen_dir_rdonly(dir: &Dir) -> Result<rustix::fd::OwnedFd, TransferError> {
    openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TransferError::Io(format!("reopen pinned directory handle failed: {e}")))
}

/// Zero-`unsafe` Linux confinement, ownership/mode verification, durable sync, and atomic no-clobber.
pub(crate) fn verify_staging_dir_security(dir: &Dir) -> Result<(), TransferError> {
    let st = fstat(dir).map_err(|e| TransferError::Io(format!("fstat staging dir failed: {e}")))?;
    let euid = geteuid().as_raw();
    if st.st_uid != euid {
        return Err(TransferError::Io(format!(
            "staging directory owner mismatch (uid {} != euid {euid})",
            st.st_uid
        )));
    }
    // Reject group/world writable staging directories; tighten to 0o700 if owned by us.
    let perm = st.st_mode & 0o777;
    if (perm & 0o022) != 0 {
        let rw_dir = reopen_dir_rdonly(dir)?;
        fchmod(&rw_dir, Mode::from_raw_mode(0o700))
            .map_err(|e| TransferError::Io(format!("fchmod staging dir 0700 failed: {e}")))?;
    }
    Ok(())
}

pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<(), TransferError> {
    let sync_fd = reopen_dir_rdonly(dir)?;
    fsync(&sync_fd).map_err(|e| TransferError::Io(format!("fsync directory handle failed: {e}")))
}

pub(crate) fn sync_file_durable(file: &File) -> Result<(), TransferError> {
    file.sync_all()
        .map_err(|e| TransferError::Io(format!("file sync_all failed: {e}")))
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

pub(crate) fn atomic_rename_noreplace(
    root_dir: &Dir,
    _root_path: &Path,
    src_rel: &str,
    dst_rel: &str,
    _expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    match renameat_with(root_dir, src_rel, root_dir, dst_rel, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(RenameOutcome::Renamed),
        Err(Errno::EXIST) => Ok(RenameOutcome::AlreadyExists),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => Err(
            TransferError::UnsupportedPlatform(
                "filesystem does not support atomic renameat2(RENAME_NOREPLACE); refusing clobbering fallback".into(),
            ),
        ),
        Err(e) => Err(TransferError::Io(format!(
            "renameat2(RENAME_NOREPLACE) failed: {e}"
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
