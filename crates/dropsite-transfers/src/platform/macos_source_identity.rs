//! Persistent source volume evidence for local APFS.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};

#[allow(unsafe_code)]
pub(crate) fn filesystem_identity(fd: impl AsFd) -> io::Result<[u8; 16]> {
    let fd = fd.as_fd().as_raw_fd();
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: stat is writable for the complete C structure.
    if unsafe { libc::fstatfs(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful fstatfs initialized the structure.
    let stat = unsafe { stat.assume_init() };
    if stat.f_flags & libc::MNT_LOCAL as u32 == 0
        || stat.f_fstypename[..5]
            .iter()
            .map(|&byte| byte as u8)
            .ne(b"apfs\0".iter().copied())
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // getattrlist packs the native-endian u32 length followed by the UUID.
    let mut result = [0u32; 5];
    // SAFETY: the descriptor remains open and both pointers refer to writable
    // storage of their declared sizes. The only data attribute selected is UUID.
    let status = unsafe {
        libc::fgetattrlist(
            fd,
            (&raw mut attributes).cast(),
            result.as_mut_ptr().cast(),
            std::mem::size_of_val(&result),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if result[0] != std::mem::size_of_val(&result) as u32 || result[1..] == [0; 4] {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut uuid = [0u8; 16];
    for (word, output) in result[1..].iter().zip(uuid.as_chunks_mut::<4>().0) {
        output.copy_from_slice(&word.to_ne_bytes());
    }
    Ok(uuid)
}
