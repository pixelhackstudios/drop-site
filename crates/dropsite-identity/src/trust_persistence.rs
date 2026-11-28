use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Serialize, de::DeserializeOwned};

use super::{PersistedTrustFile, TrustEntries};
use crate::{DeviceId, IdentityError};

pub(super) struct DiskTrust {
    path: PathBuf,
    lock: PathBuf,
    pending: PathBuf,
}

impl DiskTrust {
    pub(super) fn new(path: &Path) -> Result<Self, IdentityError> {
        let path = std::path::absolute(path).map_err(|err| storage("resolve trust file", err))?;
        let parent = path
            .parent()
            .ok_or_else(|| trust_error("trust file has no parent"))?;
        fs::create_dir_all(parent).map_err(|err| storage("create trust directory", err))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| trust_error("trust file has no name"))?;
        let path = fs::canonicalize(parent)
            .map_err(|err| storage("resolve trust directory", err))?
            .join(file_name);
        Ok(Self {
            lock: path.with_extension("trust.lock"),
            pending: path.with_extension("trust.revocations"),
            path,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn sync_directory(&self) -> Result<(), IdentityError> {
        sync_parent(&self.path)
    }

    /// Keep the lock inode stable across replacements of data and journal.
    pub(super) fn lock(&self) -> Result<File, IdentityError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock)
            .map_err(|err| storage("open trust lock", err))?;
        file.lock()
            .map_err(|err| storage("acquire trust lock", err))?;
        Ok(file)
    }

    pub(super) fn read_entries(&self) -> Result<TrustEntries, IdentityError> {
        let Some(parsed) = read_record::<PersistedTrustFile>(&self.path)? else {
            return Ok(TrustEntries::default());
        };
        if parsed.version != 1 {
            return Err(trust_error(format!(
                "unsupported trust store version {}",
                parsed.version
            )));
        }
        let mut entries = TrustEntries {
            devices: parsed
                .devices
                .into_iter()
                .map(|record| (record.device_id, record))
                .collect(),
            generations: parsed.generations,
        };
        entries
            .generations
            .retain(|id, _| entries.devices.contains_key(id));
        Ok(entries)
    }

    pub(super) fn write_entries(&self, entries: &TrustEntries) -> Result<(), IdentityError> {
        let record = PersistedTrustFile {
            version: 1,
            devices: entries.devices.values().cloned().collect(),
            generations: entries.generations.clone(),
        };
        replace_record(&self.path, &self.path.with_extension("trust.tmp"), &record)
    }

    pub(super) fn read_pending(&self) -> Result<BTreeSet<DeviceId>, IdentityError> {
        Ok(read_record(&self.pending)?.unwrap_or_default())
    }

    pub(super) fn write_pending(&self, ids: &BTreeSet<DeviceId>) -> Result<(), IdentityError> {
        replace_record(
            &self.pending,
            &self.path.with_extension("trust.revocations.tmp"),
            ids,
        )
    }
}

fn read_record<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, IdentityError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(storage("read persisted trust record", err)),
    };
    ciborium::from_reader(bytes.as_slice())
        .map(Some)
        .map_err(|err| storage("decode persisted trust record", err))
}

fn replace_record(path: &Path, temp: &Path, record: &impl Serialize) -> Result<(), IdentityError> {
    let mut encoded = Vec::new();
    ciborium::into_writer(record, &mut encoded)
        .map_err(|err| storage("encode trust record", err))?;
    let mut file =
        File::create(temp).map_err(|err| storage("create temporary trust record", err))?;
    file.write_all(&encoded)
        .map_err(|err| storage("write temporary trust record", err))?;
    file.sync_all()
        .map_err(|err| storage("sync temporary trust record", err))?;
    drop(file);
    fs::rename(temp, path).map_err(|err| storage("replace trust record", err))?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<(), IdentityError> {
    #[cfg(test)]
    if path.file_name().is_some_and(|name| name == "trust.cbor")
        && tests::FAIL_TRUST_SYNC.with(|flag| flag.replace(false))
    {
        return Err(trust_error(
            "sync trust directory after replacement: injected failure",
        ));
    }
    #[cfg(unix)]
    File::open(path.parent().expect("validated trust directory"))
        .and_then(|dir| dir.sync_all())
        .map_err(|err| storage("sync trust directory after replacement", err))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(super) fn trust_error(detail: impl Into<String>) -> IdentityError {
    IdentityError::TrustStore(detail.into())
}

fn storage(operation: &str, err: impl std::fmt::Display) -> IdentityError {
    trust_error(format!("{operation}: {err}"))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use crate::{FileTrustStore, LocalIdentity, TrustStore, TrustedDeviceRecord};

    thread_local! {
        pub(super) static FAIL_TRUST_SYNC: Cell<bool> = const { Cell::new(false) };
    }

    #[test]
    fn ambiguous_directory_sync_keeps_the_pending_revocation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("trust.cbor");
        let store = FileTrustStore::open(&path).unwrap();
        let identity = LocalIdentity::generate("peer").unwrap();
        let id = identity.device_id();
        store
            .trust_device(TrustedDeviceRecord {
                device_id: id,
                user_id: identity.user_id(),
                device_label: "peer".into(),
                trusted_at_unix: 1,
            })
            .unwrap();
        FAIL_TRUST_SYNC.set(true);
        let error = store.revoke_device(&id).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("sync trust directory after replacement")
        );
        let disk = super::DiskTrust::new(&path).unwrap();
        assert!(disk.read_pending().unwrap().contains(&id));
        drop(store);
        let reopened = FileTrustStore::open(&path).unwrap();
        assert!(!reopened.is_trusted(&id).unwrap());
        assert!(reopened.revoke_device(&id).unwrap());
        assert!(!disk.read_pending().unwrap().contains(&id));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn ambiguous_grant_reports_failure_and_requires_sync_for_resume() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("trust.cbor");
        let store = FileTrustStore::open(&path).unwrap();
        let identity = LocalIdentity::generate("peer").unwrap();
        let id = identity.device_id();
        let record = TrustedDeviceRecord {
            device_id: id,
            user_id: identity.user_id(),
            device_label: "peer".into(),
            trusted_at_unix: 1,
        };
        FAIL_TRUST_SYNC.set(true);
        assert!(
            store
                .trust_device(record.clone())
                .unwrap_err()
                .to_string()
                .contains("sync trust directory")
        );
        assert!(
            store.is_trusted(&id).unwrap(),
            "ordinary trust sees the renamed file"
        );
        FAIL_TRUST_SYNC.set(true);
        assert!(store.trust_generation(&id).is_err());
        store.trust_device(record).unwrap();
        let generation = store.trust_generation(&id).unwrap().unwrap();
        assert_eq!(
            FileTrustStore::open(&path)
                .unwrap()
                .trust_generation(&id)
                .unwrap(),
            Some(generation)
        );
    }
}
