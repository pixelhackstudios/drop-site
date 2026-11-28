use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_std::fs::Dir;
use rustix::fs::{
    FileType, Mode, OFlags, RenameFlags, fchmod, fstat, fstatvfs, fsync, openat, renameat_with,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::platform::{DurabilityLevel, RenameOutcome, StagedFileEvidence, system_time_to_nanos};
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
    let perm = st.st_mode & 0o777;
    if (perm & 0o022) != 0 {
        let rw_dir = reopen_dir_rdonly(dir)?;
        fchmod(&rw_dir, Mode::from_raw_mode(0o700))
            .map_err(|e| TransferError::Io(format!("fchmod staging dir 0700 failed: {e}")))?;
    }
    Ok(())
}

pub(crate) fn sync_dir_handle(dir: &Dir) -> Result<DurabilityLevel, TransferError> {
    let sync_fd = reopen_dir_rdonly(dir)?;
    fsync(&sync_fd)
        .map_err(|e| TransferError::Io(format!("fsync directory handle failed: {e}")))?;
    Ok(DurabilityLevel::FullDirectoryAndFileSync)
}

pub(crate) fn sync_file_durable_level(file: &File) -> Result<DurabilityLevel, TransferError> {
    file.sync_all()
        .map_err(|e| TransferError::Io(format!("file sync_all failed: {e}")))?;
    Ok(DurabilityLevel::FullDirectoryAndFileSync)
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
/// `renameat2(RENAME_NOREPLACE)`, verifying exact `expected_id` both before and after rename
/// (`INV-FS-02`, `P1-09` — zero intermediate directory traversal).
pub(crate) fn atomic_rename_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    verify_entry_identity(transfer_dir, src_name, expected_id)?;
    match renameat_with(transfer_dir, src_name, root_dir, dst_name, RenameFlags::NOREPLACE) {
        Ok(()) => {
            // P1-14: Commit boundary crossed! Any post-rename verification error MUST be classified
            // as post-commit so Core preserves the committed file and recovery journal.
            verify_entry_identity(root_dir, dst_name, expected_id).map_err(|e| {
                TransferError::PostCommitFailure(format!(
                    "post-rename identity verification failed: {e}"
                ))
            })?;
            Ok(RenameOutcome::Renamed)
        }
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

pub(crate) fn atomic_rename_dir_noreplace(
    transfer_dir: &Dir,
    root_dir: &Dir,
    src_name: &str,
    dst_name: &str,
    expected_id: FileIdentity,
) -> Result<RenameOutcome, TransferError> {
    verify_dir_entry_identity(transfer_dir, src_name, expected_id)?;
    match renameat_with(
        transfer_dir,
        src_name,
        root_dir,
        dst_name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            verify_dir_entry_identity(root_dir, dst_name, expected_id).map_err(|e| {
                TransferError::PostCommitFailure(format!(
                    "post-rename directory identity verification failed: {e}"
                ))
            })?;
            Ok(RenameOutcome::Renamed)
        }
        Err(Errno::EXIST) => Ok(RenameOutcome::AlreadyExists),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
            Err(TransferError::UnsupportedPlatform(
                "filesystem does not support atomic renameat2(RENAME_NOREPLACE) for directories"
                    .into(),
            ))
        }
        Err(e) => Err(TransferError::Io(format!(
            "renameat2(RENAME_NOREPLACE) dir failed: {e}"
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
