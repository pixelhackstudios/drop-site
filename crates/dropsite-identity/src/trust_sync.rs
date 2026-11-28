//! Strongest unprivileged persistence for trust records on each platform
//! (`INV-FS-03`).
//!
//! - Linux: `fsync` of the record and of its parent directory.
//! - macOS: `F_FULLFSYNC` of the record and of its parent directory. A file
//!   system that rejects `F_FULLFSYNC` falls back to `fsync`, which lacks the
//!   drive cache barrier.
//! - Windows: `FlushFileBuffers` before and after the rename. Unprivileged
//!   NTFS offers no parent-directory flush, so sudden power loss can still roll
//!   a rename back. `SECURITY.md` states this weaker level.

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

/// Complete a replacement of `path`. POSIX platforms synchronize the parent
/// directory. Windows documents no unprivileged directory flush, so it flushes
/// the replaced record through a fresh handle after the rename.
pub(crate) fn sync_after_replace(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        sync_file(&std::fs::OpenOptions::new().write(true).open(path)?)
    }
    #[cfg(not(windows))]
    {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("trust record has no parent directory"))?;
        sync_file(&File::open(parent)?)
    }
}
