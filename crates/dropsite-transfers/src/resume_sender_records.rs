use std::ffi::OsStr;
use std::io::{ErrorKind, Read, Write};

use cap_std::fs::Dir;
use dropsite_identity::DeviceId;
use dropsite_protocol::{decode_canonical_bounded, encode_cde_bounded};
use serde::{Serialize, de::DeserializeOwned};

use crate::TransferError;
use crate::platform::{
    open_child_file_create_new_nofollow, open_child_file_nofollow, sync_dir_handle,
    sync_file_durable_level,
};

const MAX_RECORD_BYTES: usize = 8192;
const RECORD_SUFFIX: &str = ".cbor";

pub(crate) trait SenderRecord: Serialize + DeserializeOwned {
    fn id(&self) -> [u8; 16];
    fn receiver(&self) -> DeviceId;
    fn validate(&self) -> Result<(), TransferError>;
}

pub(crate) fn record_name(id: [u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut name = String::with_capacity(32 + RECORD_SUFFIX.len());
    for byte in id {
        write!(&mut name, "{byte:02x}").expect("write to String");
    }
    name.push_str(RECORD_SUFFIX);
    name
}

/// Run under the sender profile lock, which also protects the sibling store.
pub(crate) fn reconcile<T: SenderRecord>(
    dir: &Dir,
    excluded: Option<&str>,
    mut keep: impl FnMut(&T) -> bool,
) -> Result<Vec<T>, TransferError> {
    let mut names = Vec::new();
    for entry in dir.entries().map_err(io_error)? {
        let name = entry.map_err(io_error)?.file_name();
        if !excluded.is_some_and(|excluded| name == excluded) {
            names.push(name);
        }
    }
    let mut kept = Vec::new();
    let mut removed = false;
    for name in names {
        let record = name
            .to_str()
            .filter(|name| name.ends_with(RECORD_SUFFIX))
            .and_then(|name| read_named::<T>(dir, name).ok());
        match record {
            Some(record) if keep(&record) => kept.push(record),
            _ => {
                remove_entry(dir, &name)?;
                removed = true;
            }
        }
    }
    if removed {
        sync_dir_handle(dir)?;
    }
    Ok(kept)
}

pub(crate) fn contains(dir: &Dir, id: [u8; 16]) -> Result<bool, TransferError> {
    match dir.symlink_metadata(record_name(id)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(error)),
    }
}

pub(crate) fn read<T: SenderRecord>(dir: &Dir, id: [u8; 16]) -> Result<Option<T>, TransferError> {
    if !contains(dir, id)? {
        return Ok(None);
    }
    read_named(dir, &record_name(id)).map(Some)
}

fn read_named<T: SenderRecord>(dir: &Dir, name: &str) -> Result<T, TransferError> {
    let (file, evidence) = open_child_file_nofollow(dir, name, None, true)?;
    if evidence.size > MAX_RECORD_BYTES as u64 {
        return Err(TransferError::Io("sender resume record too large".into()));
    }
    let mut bytes = Vec::with_capacity(evidence.size as usize);
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    let record: T = decode_canonical_bounded(&bytes, MAX_RECORD_BYTES)?;
    record.validate()?;
    if record_name(record.id()) != name {
        return Err(TransferError::Io("sender resume ID mismatch".into()));
    }
    Ok(record)
}

pub(crate) fn create<T: SenderRecord>(dir: &Dir, record: &T) -> Result<(), TransferError> {
    let data = encode_cde_bounded(record, MAX_RECORD_BYTES)?;
    let name = record_name(record.id());
    let temp = format!("{name}.tmp");
    let (mut file, _) = open_child_file_create_new_nofollow(dir, &temp, None)?;
    let written = file
        .write_all(&data)
        .map_err(io_error)
        .and_then(|()| sync_file_durable_level(&file).map(|_| ()));
    drop(file);
    if let Err(error) = written {
        let _ = dir.remove_file(&temp);
        return Err(error);
    }
    dir.rename(&temp, dir, &name).map_err(io_error)?;
    sync_dir_handle(dir)?;
    Ok(())
}

pub(crate) fn remove(dir: &Dir, id: [u8; 16]) -> Result<(), TransferError> {
    remove_entry(dir, OsStr::new(&record_name(id)))?;
    sync_dir_handle(dir)?;
    Ok(())
}

fn remove_entry(dir: &Dir, name: &OsStr) -> Result<(), TransferError> {
    match dir.remove_file(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(error)),
    }
}

fn io_error(error: std::io::Error) -> TransferError {
    TransferError::Io(format!("sender resume store: {error}"))
}
