//! Strongest unprivileged persistence for trust records on each platform
//! (`INV-FS-03`).
//!
//! - Linux: `fsync` of the record and of its parent directory.
//! - macOS: `F_FULLFSYNC` of the record and of its parent directory. A file
//!   system that rejects `F_FULLFSYNC` falls back to `fsync`, which lacks the
//!   drive cache barrier.
//! - Windows (owner decision D2): the temporary record is written through a
//!   `FILE_FLAG_WRITE_THROUGH` handle and flushed with `FlushFileBuffers`
//!   before the rename; after the rename the replaced record is reopened with
//!   `FILE_FLAG_WRITE_THROUGH` and flushed again. Microsoft documents that a
//!   write-through request makes NTFS flush the metadata changes resulting
//!   from that request. `std::fs::rename` issues the rename without
//!   write-through, and a handle-based write-through rename requires `unsafe`,
//!   which this crate forbids. Unprivileged NTFS offers no parent-directory
//!   flush, so sudden power loss can still roll a rename back, including a
//!   revocation. `SECURITY.md` states this level and its consequence.

use std::fs::File;
use std::io;
use std::path::Path;

/// Synchronize a file's data and metadata.
pub(crate) fn sync_file(file: &File) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    {
        use rustix::io::Errno;
        match rustix::fs::fcntl_fullfsync(file) {
            Ok(()) => Ok(()),
            Err(Errno::NOTSUP | Errno::INVAL) => file.sync_all(),
            Err(error) => Err(error.into()),
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    file.sync_all()
}

/// Create (truncating) a temporary record for replacement. On Windows every
/// write goes through to the device (`FILE_FLAG_WRITE_THROUGH`).
pub(crate) fn create_record(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH);
    }
    options.open(path)
}

/// Complete a replacement of `path`. POSIX platforms synchronize the parent
/// directory. Windows documents no unprivileged directory flush, so it flushes
/// the replaced record through a fresh handle after the rename.
pub(crate) fn sync_after_replace(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let replaced = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH)
            .open(path)?;
        sync_file(&replaced)
    }
    #[cfg(not(windows))]
    {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("trust record has no parent directory"))?;
        sync_file(&File::open(parent)?)
    }
}
