//! Persistent source evidence for NTFS, whose file ID includes an MFT sequence.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx, GetVolumeInformationByHandleW,
};

#[allow(unsafe_code)]
pub(crate) fn filesystem_identity(fd: &impl AsRawHandle) -> io::Result<u64> {
    let mut name = [0u16; 261];
    // SAFETY: fd is live, the name output is writable for the specified
    // number of UTF-16 code units, and all other outputs are optional.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            fd.as_raw_handle() as HANDLE,
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if name[..5].iter().copied().ne("NTFS\0".encode_utf16()) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(file_id_info(fd)?.VolumeSerialNumber)
}

pub(crate) fn object_identity(fd: &impl AsRawHandle, volume: u64) -> io::Result<[u8; 8]> {
    let info = file_id_info(fd)?;
    let (ntfs_id, high) = info.FileId.Identifier.split_at(8);
    if info.VolumeSerialNumber != volume || high != [0; 8] || ntfs_id == [0; 8] {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(ntfs_id.try_into().expect("fixed NTFS file ID length"))
}

#[allow(unsafe_code)]
fn file_id_info(fd: &impl AsRawHandle) -> io::Result<FILE_ID_INFO> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: fd is live and info is a writable FILE_ID_INFO of the
    // exact size required by the FileIdInfo information class.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            fd.as_raw_handle() as HANDLE,
            FileIdInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}
