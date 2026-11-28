use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::TransferError;

/// Kernel file identity preserved across atomic rename and used to detect path replacement
/// (`INV-FS-05`) and verify finalized target identity on crash recovery (`INV-FS-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileIdentity {
    Unix {
        dev: u64,
        ino: u64,
    },
    Windows {
        volume_serial: u32,
        file_index_high: u32,
        file_index_low: u32,
    },
}

/// Abstract free-space & free-inode oracle allowing OS-native checks in production and
/// deterministic resource-exhaustion simulation in automated tests.
pub trait FreeSpaceProvider: Send + Sync {
    fn available_bytes(&self, path: &Path) -> Result<u64, TransferError>;

    /// Available unprivileged filesystem inodes when the underlying OS/filesystem exposes a fixed
    /// inode pool (`statvfs.f_files > 0` on Unix); `None` on dynamic-inode filesystems or Windows.
    fn available_inodes(&self, _path: &Path) -> Option<u64> {
        None
    }
}

/// OS-native free-space provider (`statvfs` on Unix, `GetDiskFreeSpaceExW` on Windows).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsFreeSpaceProvider;

impl FreeSpaceProvider for OsFreeSpaceProvider {
    fn available_bytes(&self, path: &Path) -> Result<u64, TransferError> {
        os_available_bytes(path)
    }

    fn available_inodes(&self, path: &Path) -> Option<u64> {
        os_available_inodes(path)
    }
}

#[cfg(unix)]
fn os_available_inodes(path: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(path).ok()?;
    if stat.f_files == 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some(stat.f_favail as u64)
}

#[cfg(not(unix))]
fn os_available_inodes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(unix)]
fn os_available_bytes(path: &Path) -> Result<u64, TransferError> {
    let stat = rustix::fs::statvfs(path)
        .map_err(|e| TransferError::Io(format!("statvfs failed: {e}")))?;
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    #[allow(clippy::unnecessary_cast)]
    Ok((stat.f_bavail as u64).saturating_mul(frsize as u64))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_available_bytes(path: &Path) -> Result<u64, TransferError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free_avail: u64 = 0;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `free_avail` is a valid
    // writable `u64` pointer; null pointers for total/total_free are permitted by Win32 docs.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(TransferError::Io(format!(
            "GetDiskFreeSpaceExW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(free_avail)
}

#[cfg(not(any(unix, windows)))]
fn os_available_bytes(_path: &Path) -> Result<u64, TransferError> {
    Err(TransferError::UnsupportedPlatform(
        "free-space query not implemented on this OS".into(),
    ))
}

/// Deterministic test implementation of `FreeSpaceProvider`.
pub struct MockFreeSpaceProvider {
    available: AtomicU64,
    /// `u64::MAX` sentinel represents `None` (no fixed inode pool).
    available_inodes: AtomicU64,
}

impl MockFreeSpaceProvider {
    pub fn new(available_bytes: u64) -> Self {
        Self {
            available: AtomicU64::new(available_bytes),
            available_inodes: AtomicU64::new(u64::MAX),
        }
    }

    pub fn with_inodes(available_bytes: u64, available_inodes: u64) -> Self {
        Self {
            available: AtomicU64::new(available_bytes),
            available_inodes: AtomicU64::new(available_inodes.min(u64::MAX - 1)),
        }
    }

    pub fn set_available_bytes(&self, available_bytes: u64) {
        self.available.store(available_bytes, Ordering::SeqCst);
    }

    pub fn set_available_inodes(&self, available_inodes: Option<u64>) {
        let v = available_inodes.map_or(u64::MAX, |n| n.min(u64::MAX - 1));
        self.available_inodes.store(v, Ordering::SeqCst);
    }
}

impl FreeSpaceProvider for MockFreeSpaceProvider {
    fn available_bytes(&self, _path: &Path) -> Result<u64, TransferError> {
        Ok(self.available.load(Ordering::SeqCst))
    }

    fn available_inodes(&self, _path: &Path) -> Option<u64> {
        let v = self.available_inodes.load(Ordering::SeqCst);
        (v != u64::MAX).then_some(v)
    }
}

/// Verify `available_inodes >= required_inodes + already_reserved + min_free_inodes` without overflow.
pub fn check_inode_budget(
    available_inodes: u64,
    required_inodes: u64,
    already_reserved: u64,
    min_free_inodes: u64,
) -> Result<(), TransferError> {
    let total_needed = required_inodes
        .checked_add(already_reserved)
        .and_then(|v| v.checked_add(min_free_inodes))
        .ok_or(TransferError::InsufficientStorage {
            required: required_inodes,
            floor: min_free_inodes,
            available: available_inodes,
        })?;
    if available_inodes < total_needed {
        return Err(TransferError::InsufficientStorage {
            required: required_inodes.saturating_add(already_reserved),
            floor: min_free_inodes,
            available: available_inodes,
        });
    }
    Ok(())
}

/// Verify `available_bytes >= required_bytes + already_reserved + min_free_space` without overflow.
pub fn check_space_budget(
    available_bytes: u64,
    required_bytes: u64,
    already_reserved: u64,
    min_free_space: u64,
) -> Result<(), TransferError> {
    let total_needed = required_bytes
        .checked_add(already_reserved)
        .and_then(|v| v.checked_add(min_free_space))
        .ok_or(TransferError::InsufficientStorage {
            required: required_bytes,
            floor: min_free_space,
            available: available_bytes,
        })?;
    if available_bytes < total_needed {
        return Err(TransferError::InsufficientStorage {
            required: required_bytes.saturating_add(already_reserved),
            floor: min_free_space,
            available: available_bytes,
        });
    }
    Ok(())
}

/// Returns `true` if `path_a` and `path_b` reside on the same filesystem/volume (or conservatively
/// `true` if either filesystem cannot be distinguished, so aggregate disk budgets never undercount).
pub fn same_filesystem(path_a: &Path, path_b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(path_a), std::fs::metadata(path_b)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev(),
            _ => true,
        }
    }
    #[cfg(windows)]
    {
        match (windows_volume_root(path_a), windows_volume_root(path_b)) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(&b),
            _ => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path_a, path_b);
        true
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_volume_root(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut out = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `out` is a valid writable buffer of `out.len()` u16s.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if ok == 0 {
        return None;
    }
    let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    Some(String::from_utf16_lossy(&out[..len]))
}

/// Transport-independent outgoing byte stream abstraction implemented by `dropsite-core`
/// over QUIC streams in Slice 2 (`MODULARITY.md`: keeps `dropsite-transfers` transport-free).
pub trait TransferDataSink: Send {
    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<(), TransferError>> + Send + 'a;
    fn finish(&mut self) -> Result<(), TransferError>;
}

/// Transport-independent incoming byte stream abstraction implemented by `dropsite-core`
/// over QUIC streams in Slice 2.
pub trait TransferDataSource: Send {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, TransferError>> + Send + 'a;
}
