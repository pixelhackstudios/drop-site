use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::SystemTime;

use crate::{FileIdentity, OpenFilePermit, TransferError, ValidatedFileName};

/// Pre-offer pinned sender source file (`INV-FS-05`).
///
/// Opened safely BEFORE `TransferOffer` is transmitted (without blocking on FIFOs/special files
/// and without following symlinks/reparse points), keeping the open handle and `OpenFilePermit`
/// alive through consent, preparation, and streaming.
pub struct PinnedSourceFile {
    file: File,
    _permit: OpenFilePermit,
    file_name: ValidatedFileName,
    identity: FileIdentity,
    expected_len: u64,
    expected_mtime: Option<SystemTime>,
}

impl PinnedSourceFile {
    /// Open and pin `path` safely, rejecting symlinks, reparse points, FIFOs, sockets, devices,
    /// directories, and hostile filenames. Never blocks indefinitely on special files.
    pub fn open(path: &Path, permit: OpenFilePermit) -> Result<Self, TransferError> {
        let raw_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
            TransferError::InvalidFileName("source path lacks valid UTF-8 filename".into())
        })?;
        let file_name = ValidatedFileName::parse(raw_name)?;

        let (file, identity, expected_len, expected_mtime) = open_regular_pinned(path)?;

        // Confirm the path itself points to the exact pinned identity (no symlink race).
        verify_path_identity(path, identity, &permit)?;

        Ok(Self {
            file,
            _permit: permit,
            file_name,
            identity,
            expected_len,
            expected_mtime,
        })
    }

    pub fn file_name(&self) -> &ValidatedFileName {
        &self.file_name
    }

    pub fn total_bytes(&self) -> u64 {
        self.expected_len
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    /// Re-verify both the pinned open handle (`fstat` len/mtime) AND the original path
    /// (`symlink_metadata` identity & regular-file check) to detect symlink swaps, atomic
    /// replacements (including same-size files), truncation, extension, or mtime-visible edits.
    pub fn verify_unchanged(&self, original_path: &Path) -> Result<(), TransferError> {
        verify_path_identity(original_path, self.identity, &self._permit)?;
        let meta = self
            .file
            .metadata()
            .map_err(|e| TransferError::SourceMutated(format!("handle metadata failed: {e}")))?;
        if !meta.is_file() {
            return Err(TransferError::SourceMutated(
                "pinned source is no longer a regular file".into(),
            ));
        }
        if meta.len() != self.expected_len {
            return Err(TransferError::SourceMutated(format!(
                "source length mutated ({} -> {})",
                self.expected_len,
                meta.len()
            )));
        }
        if meta.modified().ok() != self.expected_mtime {
            return Err(TransferError::SourceMutated(
                "source modification timestamp changed".into(),
            ));
        }
        Ok(())
    }

    pub fn into_parts(self) -> (File, OpenFilePermit, FileIdentity, u64) {
        (self.file, self._permit, self.identity, self.expected_len)
    }
}

#[cfg(unix)]
fn open_regular_pinned(
    path: &Path,
) -> Result<(File, FileIdentity, u64, Option<SystemTime>), TransferError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    // O_NOFOLLOW rejects symlinks atomically; O_NONBLOCK prevents hanging on FIFOs/pipes.
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| TransferError::UnsupportedSourceType(format!("safe open rejected: {e}")))?;

    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("fstat source failed: {e}")))?;
    if !meta.is_file() {
        return Err(TransferError::UnsupportedSourceType(
            "source must be a regular file (special files, FIFOs, and directories forbidden)"
                .into(),
        ));
    }

    // Clear O_NONBLOCK now that the FD is verified to be a regular file.
    if let Ok(cur) = fcntl_getfl(&file) {
        let _ = fcntl_setfl(&file, cur - OFlags::NONBLOCK);
    }

    let identity = FileIdentity::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    };
    Ok((file, identity, meta.len(), meta.modified().ok()))
}

#[cfg(unix)]
fn verify_path_identity(
    path: &Path,
    expected: FileIdentity,
    _permit: &OpenFilePermit,
) -> Result<(), TransferError> {
    use std::os::unix::fs::MetadataExt;

    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| TransferError::SourceMutated(format!("source path disappeared: {e}")))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(TransferError::SourceMutated(
            "source path replaced with symlink or non-regular file".into(),
        ));
    }
    let actual = FileIdentity::Unix {
        dev: lmeta.dev(),
        ino: lmeta.ino(),
    };
    if actual != expected {
        return Err(TransferError::SourceMutated(
            "source path replaced with a different file (inode changed)".into(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_file_identity(file: &File) -> Result<FileIdentity, TransferError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a live Win32 file handle and `info` is a valid mutable
    // `BY_HANDLE_FILE_INFORMATION` struct pointer.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(TransferError::Io(format!(
            "GetFileInformationByHandle failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(FileIdentity::Windows {
        volume_serial: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
    })
}

#[cfg(windows)]
fn open_regular_pinned(
    path: &Path,
) -> Result<(File, FileIdentity, u64, Option<SystemTime>), TransferError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| TransferError::UnsupportedSourceType(format!("safe open rejected: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| TransferError::Io(format!("source metadata failed: {e}")))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        return Err(TransferError::UnsupportedSourceType(
            "source must be a regular non-reparse file".into(),
        ));
    }
    let identity = windows_file_identity(&file)?;
    Ok((file, identity, meta.len(), meta.modified().ok()))
}

#[cfg(windows)]
fn verify_path_identity(
    path: &Path,
    expected: FileIdentity,
    permit: &OpenFilePermit,
) -> Result<(), TransferError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let _probe_permit = permit.try_acquire_sibling()?;
    let probe = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| TransferError::SourceMutated(format!("source path disappeared: {e}")))?;
    let meta = probe
        .metadata()
        .map_err(|e| TransferError::SourceMutated(format!("source metadata failed: {e}")))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        return Err(TransferError::SourceMutated(
            "source path replaced with reparse point or non-regular file".into(),
        ));
    }
    if windows_file_identity(&probe)? != expected {
        return Err(TransferError::SourceMutated(
            "source path replaced with a different file".into(),
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn open_regular_pinned(
    _path: &Path,
) -> Result<(File, FileIdentity, u64, Option<SystemTime>), TransferError> {
    Err(TransferError::UnsupportedPlatform(
        "source pinning unsupported on this OS".into(),
    ))
}

#[cfg(not(any(unix, windows)))]
fn verify_path_identity(
    _path: &Path,
    _expected: FileIdentity,
    _permit: &OpenFilePermit,
) -> Result<(), TransferError> {
    Err(TransferError::UnsupportedPlatform(
        "source pinning unsupported on this OS".into(),
    ))
}
