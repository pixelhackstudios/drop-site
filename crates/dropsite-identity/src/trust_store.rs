use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

#[path = "trust_persistence.rs"]
mod persistence;
pub use persistence::TrustPersistenceFaults;
use persistence::{DiskTrust, trust_error};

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

    /// Run `commit` only if `device_id` is trusted (`required: None`) or
    /// trusted under exactly `required`, and return whether it ran. A store
    /// that other processes can modify must hold its lock across `commit`, so
    /// that `commit` is ordered entirely before or after any trust change.
    /// This default is only ordered against changes made through `self`.
    fn commit_if_trusted(
        &self,
        device_id: &DeviceId,
        required: Option<TrustGeneration>,
        commit: &mut dyn FnMut(),
    ) -> Result<bool, IdentityError> {
        let trusted = match required {
            None => self.is_trusted(device_id)?,
            Some(generation) => self.trust_generation(device_id)? == Some(generation),
        };
        if trusted {
            commit();
        }
        Ok(trusted)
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

/// File-backed trust uses a stable profile lock and reloads the authoritative
/// records for each operation. The in-memory entries are used only in ephemeral mode.
pub struct FileTrustStore {
    disk: Option<DiskTrust>,
    ephemeral: RwLock<TrustEntries>,
    failed_revocations: Arc<RwLock<BTreeSet<DeviceId>>>,
}

impl FileTrustStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        Self::open_with_faults(path, TrustPersistenceFaults::default())
    }

    #[doc(hidden)]
    pub fn open_with_faults(
        path: impl Into<PathBuf>,
        faults: TrustPersistenceFaults,
    ) -> Result<Self, IdentityError> {
        let disk = DiskTrust::with_faults(&path.into(), faults)?;
        let _lock = disk.lock()?;
        let mut entries = disk.read_entries()?;
        let pending = disk.read_pending()?;
        let mut migrated = false;
        for id in entries.devices.keys().filter(|id| !pending.contains(id)) {
            if let std::collections::btree_map::Entry::Vacant(entry) =
                entries.generations.entry(*id)
            {
                entry.insert(new_generation()?);
                migrated = true;
            }
        }
        if migrated {
            disk.write_entries(&entries)?;
        }
        let failed_revocations = shared_failed_revocations(disk.path())?;
        Ok(Self {
            disk: Some(disk),
            failed_revocations,
            ..Self::ephemeral()
        })
    }

    pub fn ephemeral() -> Self {
        Self {
            disk: None,
            ephemeral: RwLock::new(TrustEntries::default()),
            failed_revocations: Arc::default(),
        }
    }

    fn read<T>(&self, project: impl FnOnce(&TrustEntries) -> T) -> Result<T, IdentityError> {
        let Some(disk) = &self.disk else {
            let entries = self
                .ephemeral
                .read()
                .map_err(|_| trust_error("trust lock poisoned"))?;
            return Ok(project(&entries));
        };
        let _lock = disk.lock()?;
        let mut entries = disk.read_entries()?;
        let pending = disk.read_pending()?;
        let failed = self
            .failed_revocations
            .read()
            .map_err(|_| trust_error("trust lock poisoned"))?;
        let grants = disk.read_pending_grants()?;
        for id in pending.iter().chain(failed.iter()).chain(grants.iter()) {
            entries.remove(id);
        }
        Ok(project(&entries))
    }
}

type FailedRevocations = RwLock<BTreeSet<DeviceId>>;

fn shared_failed_revocations(
    path: &std::path::Path,
) -> Result<Arc<FailedRevocations>, IdentityError> {
    static BY_PROFILE: Mutex<BTreeMap<PathBuf, Arc<FailedRevocations>>> =
        Mutex::new(BTreeMap::new());
    let mut profiles = BY_PROFILE
        .lock()
        .map_err(|_| trust_error("trust lock poisoned"))?;
    profiles.retain(|_, pending| {
        Arc::strong_count(pending) > 1 || pending.read().map_or(true, |ids| !ids.is_empty())
    });
    if let Some(pending) = profiles.get(path) {
        return Ok(Arc::clone(pending));
    }
    let pending = Arc::default();
    profiles.insert(path.to_owned(), Arc::clone(&pending));
    Ok(pending)
}

impl TrustEntries {
    fn insert(&mut self, record: TrustedDeviceRecord) -> Result<(), IdentityError> {
        if let std::collections::btree_map::Entry::Vacant(entry) =
            self.generations.entry(record.device_id)
        {
            entry.insert(new_generation()?);
        }
        self.devices.insert(record.device_id, record);
        Ok(())
    }

    fn remove(&mut self, id: &DeviceId) -> bool {
        self.generations.remove(id);
        self.devices.remove(id).is_some()
    }
}

impl TrustStore for FileTrustStore {
    fn is_trusted(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        self.read(|entries| entries.devices.contains_key(device_id))
    }

    fn get(&self, device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError> {
        self.read(|entries| entries.devices.get(device_id).cloned())
    }

    fn trust_device(&self, record: TrustedDeviceRecord) -> Result<(), IdentityError> {
        let Some(disk) = &self.disk else {
            return self
                .ephemeral
                .write()
                .map_err(|_| trust_error("trust lock poisoned"))?
                .insert(record);
        };
        let _lock = disk.lock()?;
        let pending = disk.read_pending()?;
        let failed = self
            .failed_revocations
            .read()
            .map_err(|_| trust_error("trust lock poisoned"))?;
        if pending.contains(&record.device_id) || failed.contains(&record.device_id) {
            return Err(trust_error(
                "retry pending revocation before pairing this device",
            ));
        }
        let mut entries = disk.read_entries()?;
        let mut grants = disk.read_pending_grants()?;
        let id = record.device_id;
        let needs_activation = !entries.devices.contains_key(&id) || grants.contains(&id);
        if needs_activation {
            grants.insert(id);
            disk.write_pending_grants(&grants)?;
        }
        entries.insert(record)?;
        disk.write_entries(&entries)?;
        if needs_activation {
            grants.remove(&id);
            disk.activate_grant(&grants)?;
        }
        Ok(())
    }

    fn revoke_device(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        let Some(disk) = &self.disk else {
            return Ok(self
                .ephemeral
                .write()
                .map_err(|_| trust_error("trust lock poisoned"))?
                .remove(device_id));
        };
        // Drop the local write guard before taking the disk lock. A failed first
        // write still denies authorization through this instance.
        let already_failed = !self
            .failed_revocations
            .write()
            .map_err(|_| trust_error("trust lock poisoned"))?
            .insert(*device_id);
        let _lock = disk.lock()?;
        let mut pending = disk.read_pending()?;
        let mut entries = disk.read_entries()?;
        let changed = entries.remove(device_id) || pending.contains(device_id) || already_failed;
        if changed {
            pending.insert(*device_id);
            disk.write_pending(&pending)?;
            disk.write_entries(&entries)?;
            pending.remove(device_id);
            disk.write_pending(&pending)?;
        }
        self.failed_revocations
            .write()
            .map_err(|_| trust_error("trust lock poisoned"))?
            .remove(device_id);
        Ok(changed)
    }

    fn trust_generation(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<TrustGeneration>, IdentityError> {
        // Only a persistent store executing the platform's strongest
        // unprivileged persistence contract can authorize resume. See
        // `trust_sync` for the level each platform achieves.
        if self.disk.is_none() {
            return Ok(None);
        }
        let disk = self.disk.as_ref().expect("persistent store checked above");
        self.read(|entries| {
            let generation = entries.generations.get(device_id).copied();
            if generation.is_some() {
                disk.sync_directory()?;
            }
            Ok(generation)
        })?
    }

    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError> {
        self.read(|entries| entries.devices.values().cloned().collect())
    }

    /// `commit` runs under the profile lock (or the ephemeral read lock), the
    /// same lock every trust mutation in any process takes. This is the
    /// authorization linearization point for publication (P1-14).
    fn commit_if_trusted(
        &self,
        device_id: &DeviceId,
        required: Option<TrustGeneration>,
        commit: &mut dyn FnMut(),
    ) -> Result<bool, IdentityError> {
        let disk = self.disk.as_ref();
        self.read(|entries| {
            let trusted = match required {
                None => entries.devices.contains_key(device_id),
                // As in `trust_generation`, only a persistent store authorizes resume.
                Some(generation) => {
                    disk.is_some() && entries.generations.get(device_id) == Some(&generation)
                }
            };
            if trusted && required.is_some() {
                disk.expect("persistent store checked above")
                    .sync_directory()?;
            }
            if trusted {
                commit();
            }
            Ok(trusted)
        })?
    }
}

fn new_generation() -> Result<TrustGeneration, IdentityError> {
    let mut token = [0; 32];
    OsRng
        .try_fill_bytes(&mut token)
        .map_err(|err| trust_error(format!("generate trust epoch: {err}")))?;
    Ok(TrustGeneration(token))
}
