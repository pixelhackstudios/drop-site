//! Persistent Linux source identity for filesystems with generation-bearing handles.

use std::io;
use std::os::fd::{AsFd, AsRawFd};

use rustix::ioctl::{self, Getter, Opcode};

type FsUuid = [u8; 17];
const GET_FS_UUID: Opcode = ioctl::opcode::read::<FsUuid>(0x15, 0);

#[repr(C)]
struct FileHandle {
    header: libc::file_handle,
    bytes: [u8; 8],
}

const _: () = assert!(std::mem::offset_of!(FileHandle, bytes) == 8);

#[allow(unsafe_code)]
pub(crate) fn filesystem_identity(fd: impl AsFd) -> io::Result<[u8; 16]> {
    let stat = rustix::fs::fstatfs(&fd)?;
    if stat.f_type != libc::EXT4_SUPER_MAGIC as _ {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // SAFETY: Linux FS_IOC_GETFSUUID writes exactly its UAPI fsuuid2
    // structure (one byte of length followed by sixteen bytes). Its opcode
    // uses the target's ioctl encoding. The descriptor was verified above.
    let raw = unsafe { ioctl::ioctl(fd, Getter::<GET_FS_UUID, FsUuid>::new()) }?;
    let (length, uuid) = raw.split_first_chunk::<1>().expect("fixed layout");
    let uuid: [u8; 16] = uuid.try_into().expect("fixed layout");
    if length != &[16] || uuid == [0; 16] {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(uuid)
}

#[allow(unsafe_code)]
pub(crate) fn object_identity(fd: impl AsFd) -> io::Result<[u8; 8]> {
    let mut handle = FileHandle {
        header: libc::file_handle {
            handle_bytes: 8,
            handle_type: 0,
            f_handle: [],
        },
        bytes: [0; 8],
    };
    let mut mount: libc::c_int = 0;
    let fd = fd.as_fd();
    // SAFETY: the C-layout object includes exactly the declared eight bytes
    // of writable trailing storage. The pointer is derived from the complete
    // allocation. The borrowed descriptor and both out-pointers live through
    // the call, and the empty C string selects the open object itself.
    let status = unsafe {
        libc::name_to_handle_at(
            fd.as_raw_fd(),
            c"".as_ptr(),
            (&raw mut handle).cast(),
            &mut mount,
            libc::AT_EMPTY_PATH,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    // ext-family export operations return FILEID_INO32_GEN for this query.
    // Treat the bytes as opaque, and reject every other encoding.
    if handle.header.handle_type != 1 || handle.header.handle_bytes != 8 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(handle.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn ext_source_identity_is_stable_for_reopen_and_differs_for_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let opened_dir = File::open(dir.path()).unwrap();
        let required = std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some();
        if rustix::fs::fstatfs(&opened_dir).unwrap().f_type != libc::EXT4_SUPER_MAGIC as _ {
            assert!(!required, "persistent source test requires ext4");
            assert_eq!(
                filesystem_identity(&opened_dir).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            return;
        }
        let path = dir.path().join("file");
        std::fs::write(&path, b"identical").unwrap();
        let file = File::open(&path).unwrap();
        let (uuid, before) = match filesystem_identity(&opened_dir)
            .and_then(|uuid| Ok((uuid, object_identity(&file)?)))
        {
            Ok(evidence) => evidence,
            Err(error) if !required && unavailable(&error) => return,
            Err(error) => panic!("persistent ext4 identity unavailable: {error}"),
        };
        assert_eq!(filesystem_identity(&file).unwrap(), uuid);
        assert_eq!(before, object_identity(File::open(&path).unwrap()).unwrap());
        std::fs::rename(&path, dir.path().join("previous")).unwrap();
        std::fs::write(&path, b"identical").unwrap();
        assert_ne!(before, object_identity(File::open(&path).unwrap()).unwrap());
    }

    fn unavailable(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::Unsupported
            || matches!(
                error.raw_os_error(),
                Some(libc::ENOTTY | libc::ENOSYS | libc::EPERM | libc::EACCES)
            )
    }
}
