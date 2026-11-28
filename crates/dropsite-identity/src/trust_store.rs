use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};

use crate::{DeviceId, IdentityError, UserId};

/// Device-specific trust record (`INV-SEC-04`).
/// Trusting a `DeviceId` never automatically trusts other devices under the same `UserId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDeviceRecord {
    pub device_id: DeviceId,
    pub user_id: UserId,
    pub device_label: String,
    pub trusted_at_unix: u64,
}

/// Identifies one uninterrupted grant of device trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustGeneration([u8; 32]);

pub trait TrustStore: Send + Sync {
    fn is_trusted(&self, device_id: &DeviceId) -> Result<bool, IdentityError>;
    fn get(&self, device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError>;
    /// Stores without durable generation support cannot authorize resume.
    fn trust_generation(
        &self,
        _device_id: &DeviceId,
    ) -> Result<Option<TrustGeneration>, IdentityError> {
        Ok(None)
    }

    fn trust_device(&self, record: TrustedDeviceRecord) -> Result<(), IdentityError>;
    fn revoke_device(&self, device_id: &DeviceId) -> Result<bool, IdentityError>;
    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError>;
}

#[derive(Serialize, Deserialize, Default)]
struct PersistedTrustFile {
    version: u16,
    devices: Vec<TrustedDeviceRecord>,
    #[serde(default)]
    generations: BTreeMap<DeviceId, TrustGeneration>,
}

#[derive(Clone, Default)]
struct TrustEntries {
    devices: BTreeMap<DeviceId, TrustedDeviceRecord>,
    generations: BTreeMap<DeviceId, TrustGeneration>,
}

/// Durable CBOR-backed device trust store with atomic temp+sync+rename updates.
pub struct FileTrustStore {
    path: Option<PathBuf>,
    entries: RwLock<TrustEntries>,
}

impl FileTrustStore {
    /// Open or initialize a persistent trust store on disk.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let path = path.into();
        let mut entries = TrustEntries::default();
        if path.exists() {
            let bytes = std::fs::read(&path)
                .map_err(|e| IdentityError::TrustStore(format!("read trust store: {e}")))?;
            let parsed: PersistedTrustFile = ciborium::from_reader(bytes.as_slice())
                .map_err(|e| IdentityError::TrustStore(format!("decode trust store: {e}")))?;
            if parsed.version != 1 {
                return Err(IdentityError::TrustStore(format!(
                    "unsupported trust store version {}",
                    parsed.version
                )));
            }
            for rec in parsed.devices {
                entries.devices.insert(rec.device_id, rec);
            }
            entries.generations = parsed.generations;
            entries
                .generations
                .retain(|id, _| entries.devices.contains_key(id));
        }
        let mut migrated = false;
        for id in entries.devices.keys() {
            if let std::collections::btree_map::Entry::Vacant(entry) =
                entries.generations.entry(*id)
            {
                entry.insert(new_generation()?);
                migrated = true;
            }
        }
        let store = Self {
            path: Some(path),
            entries: RwLock::new(TrustEntries::default()),
        };
        if migrated {
            store.persist_locked(&entries)?;
        }
        Ok(Self {
            entries: RwLock::new(entries),
            ..store
        })
    }

    /// Explicit in-memory trust store for `--ephemeral` / automated tests.
    pub fn ephemeral() -> Self {
        Self {
            path: None,
            entries: RwLock::new(TrustEntries::default()),
        }
    }

    fn persist_locked(&self, entries: &TrustEntries) -> Result<(), IdentityError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IdentityError::TrustStore(format!("create trust dir: {e}")))?;
        }
        let payload = PersistedTrustFile {
            version: 1,
            devices: entries.devices.values().cloned().collect(),
            generations: entries.generations.clone(),
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&payload, &mut encoded)
            .map_err(|e| IdentityError::Serialization(e.to_string()))?;

        let tmp = path.with_extension("trust.tmp");
        {
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| IdentityError::TrustStore(format!("create temp trust file: {e}")))?;
            f.write_all(&encoded)
                .map_err(|e| IdentityError::TrustStore(format!("write temp trust file: {e}")))?;
            f.sync_all()
                .map_err(|e| IdentityError::TrustStore(format!("sync temp trust file: {e}")))?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| IdentityError::TrustStore(format!("replace trust file: {e}")))?;
        sync_parent_dir(path);
        Ok(())
    }
}

impl TrustStore for FileTrustStore {
    fn is_trusted(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        Ok(guard.devices.contains_key(device_id))
    }

    fn get(&self, device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        Ok(guard.devices.get(device_id).cloned())
    }

    fn trust_device(&self, record: TrustedDeviceRecord) -> Result<(), IdentityError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        let mut updated = guard.clone();
        if let std::collections::btree_map::Entry::Vacant(entry) =
            updated.generations.entry(record.device_id)
        {
            entry.insert(new_generation()?);
        }
        updated.devices.insert(record.device_id, record);
        self.persist_locked(&updated)?;
        *guard = updated;
        Ok(())
    }

    fn revoke_device(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        if !guard.devices.contains_key(device_id) {
            return Ok(false);
        }
        guard.devices.remove(device_id);
        guard.generations.remove(device_id);
        self.persist_locked(&guard)?;
        Ok(true)
    }

    fn trust_generation(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<TrustGeneration>, IdentityError> {
        if self.path.is_none() {
            return Ok(None);
        }
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        Ok(guard.generations.get(device_id).copied())
    }

    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        Ok(guard.devices.values().cloned().collect())
    }
}

fn new_generation() -> Result<TrustGeneration, IdentityError> {
    let mut token = [0; 32];
    OsRng
        .try_fill_bytes(&mut token)
        .map_err(|err| IdentityError::TrustStore(format!("generate trust epoch: {err}")))?;
    Ok(TrustGeneration(token))
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}
