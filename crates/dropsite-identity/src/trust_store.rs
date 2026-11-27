use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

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

pub trait TrustStore: Send + Sync {
    fn is_trusted(&self, device_id: &DeviceId) -> Result<bool, IdentityError>;
    fn get(&self, device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError>;
    fn trust_device(&self, record: TrustedDeviceRecord) -> Result<(), IdentityError>;
    fn revoke_device(&self, device_id: &DeviceId) -> Result<bool, IdentityError>;
    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError>;
}

#[derive(Serialize, Deserialize, Default)]
struct PersistedTrustFile {
    version: u16,
    devices: Vec<TrustedDeviceRecord>,
}

/// Durable CBOR-backed device trust store with atomic temp+sync+rename updates.
pub struct FileTrustStore {
    path: Option<PathBuf>,
    entries: RwLock<BTreeMap<DeviceId, TrustedDeviceRecord>>,
}

impl FileTrustStore {
    /// Open or initialize a persistent trust store on disk.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let path = path.into();
        let mut entries = BTreeMap::new();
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
                entries.insert(rec.device_id, rec);
            }
        }
        Ok(Self {
            path: Some(path),
            entries: RwLock::new(entries),
        })
    }

    /// Explicit in-memory trust store for `--ephemeral` / automated tests.
    pub fn ephemeral() -> Self {
        Self {
            path: None,
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    fn persist_locked(
        &self,
        entries: &BTreeMap<DeviceId, TrustedDeviceRecord>,
    ) -> Result<(), IdentityError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IdentityError::TrustStore(format!("create trust dir: {e}")))?;
        }
        let payload = PersistedTrustFile {
            version: 1,
            devices: entries.values().cloned().collect(),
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
        Ok(guard.contains_key(device_id))
    }

    fn get(&self, device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        Ok(guard.get(device_id).cloned())
    }

    fn trust_device(&self, record: TrustedDeviceRecord) -> Result<(), IdentityError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        guard.insert(record.device_id, record);
        self.persist_locked(&guard)
    }

    fn revoke_device(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        let removed = guard.remove(device_id).is_some();
        if removed {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::TrustStore("lock poisoned".into()))?;
        Ok(guard.values().cloned().collect())
    }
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
