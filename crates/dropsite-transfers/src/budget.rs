use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use dropsite_identity::DeviceId;

use crate::TransferError;

pub use crate::budget_config::{
    BudgetSnapshot, DEFAULT_MAX_FOLDER_DEPTH, DEFAULT_MAX_FOLDER_ENTRIES,
    DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_MANIFEST_MEMORY_BYTES, DEFAULT_MIN_FREE_INODES,
    FOLDER_STAGING_OVERHEAD_INODES, METADATA_OVERHEAD_BYTES_PER_ENTRY, OUTBOARD_TEMP_INODES,
    SINGLE_FILE_STAGING_OVERHEAD_INODES, TransferBudgetConfig, folder_estimated_staging_bytes,
    folder_required_inodes,
};
pub use crate::budget_permits::{
    ActiveTransferPermit, BufferPoolPermit, ConnectionPermit, HashWorkerPermit,
    InodeReservationPermit, ManifestMemoryPermit, OpenFilePermit, OutboardSpacePermit,
    PendingOfferPermit, StagingSpacePermit, StreamAdmissionPermit,
};

#[derive(Default)]
pub(crate) struct BudgetCounters {
    pub connections: usize,
    pub pre_offer_streams: usize,
    pub pre_offer_streams_by_peer: BTreeMap<DeviceId, usize>,
    pub pending_offers: usize,
    pub pending_offers_by_peer: BTreeMap<DeviceId, usize>,
    pub active_transfers: usize,
    pub buffer_bytes: usize,
    pub staging_bytes: u64,
    pub outboard_bytes: u64,
    pub manifest_memory_bytes: usize,
    pub staging_inodes: u64,
    pub outboard_inodes: u64,
    pub hash_workers: usize,
    pub open_files: usize,
}

pub(crate) struct BudgetInner {
    pub cfg: TransferBudgetConfig,
    pub counters: Mutex<BudgetCounters>,
}

/// Global aggregate resource budget manager (`INV-PERF-03`) issuing worker-owned RAII permits.
#[derive(Clone)]
pub struct ResourceBudgetManager {
    inner: Arc<BudgetInner>,
}

impl ResourceBudgetManager {
    pub fn new(cfg: TransferBudgetConfig) -> Self {
        Self {
            inner: Arc::new(BudgetInner {
                cfg,
                counters: Mutex::new(BudgetCounters::default()),
            }),
        }
    }

    pub fn config(&self) -> &TransferBudgetConfig {
        &self.inner.cfg
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        let c = self.inner.counters.lock().expect("budget lock poisoned");
        BudgetSnapshot {
            active_connections: c.connections,
            active_pre_offer_streams: c.pre_offer_streams,
            active_pending_offers: c.pending_offers,
            active_transfers: c.active_transfers,
            reserved_buffer_bytes: c.buffer_bytes,
            reserved_staging_bytes: c.staging_bytes,
            reserved_outboard_bytes: c.outboard_bytes,
            reserved_manifest_memory_bytes: c.manifest_memory_bytes,
            reserved_staging_inodes: c.staging_inodes,
            reserved_outboard_inodes: c.outboard_inodes,
            active_hash_workers: c.hash_workers,
            active_open_files: c.open_files,
        }
    }

    pub fn try_acquire_connection(&self) -> Result<ConnectionPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.connections >= self.inner.cfg.max_connections {
            return Err(TransferError::BudgetExceeded("max_connections limit reached".into()));
        }
        c.connections += 1;
        Ok(ConnectionPermit { inner: self.inner.clone() })
    }

    pub fn try_acquire_pre_offer_stream(&self, peer: DeviceId) -> Result<StreamAdmissionPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.pre_offer_streams >= self.inner.cfg.max_pre_offer_streams {
            return Err(TransferError::BudgetExceeded("max_pre_offer_streams limit reached".into()));
        }
        if c.pre_offer_streams_by_peer.get(&peer).copied().unwrap_or(0) >= self.inner.cfg.max_pre_offer_streams_per_peer {
            return Err(TransferError::BudgetExceeded("max_pre_offer_streams_per_peer limit reached".into()));
        }
        c.pre_offer_streams += 1;
        *c.pre_offer_streams_by_peer.entry(peer).or_insert(0) += 1;
        Ok(StreamAdmissionPermit { inner: self.inner.clone(), peer })
    }

    pub fn try_acquire_pending_offer(&self, peer: DeviceId) -> Result<PendingOfferPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.pending_offers >= self.inner.cfg.max_pending_offers {
            return Err(TransferError::BudgetExceeded("max_pending_offers limit reached".into()));
        }
        if c.pending_offers_by_peer.get(&peer).copied().unwrap_or(0) >= self.inner.cfg.max_pending_offers_per_peer {
            return Err(TransferError::BudgetExceeded("max_pending_offers_per_peer limit reached".into()));
        }
        c.pending_offers += 1;
        *c.pending_offers_by_peer.entry(peer).or_insert(0) += 1;
        Ok(PendingOfferPermit { inner: self.inner.clone(), peer })
    }

    pub fn try_acquire_active_transfer(&self) -> Result<ActiveTransferPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.active_transfers >= self.inner.cfg.max_concurrent_transfers {
            return Err(TransferError::BudgetExceeded("max_concurrent_transfers limit reached".into()));
        }
        c.active_transfers += 1;
        Ok(ActiveTransferPermit { inner: self.inner.clone() })
    }

    pub fn try_reserve_staging_bytes(&self, bytes: u64) -> Result<StagingSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c.staging_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_staging_bytes > 0 && next > self.inner.cfg.max_staging_bytes {
            return Err(TransferError::BudgetExceeded("max_staging_bytes limit reached".into()));
        }
        c.staging_bytes = next;
        Ok(StagingSpacePermit { inner: self.inner.clone(), bytes })
    }

    pub fn try_reserve_staging_with_space(
        &self,
        bytes: u64,
        available_bytes: u64,
        share_fs_with_outboard: bool,
    ) -> Result<StagingSpacePermit, TransferError> {
        let (sp, _ip) = self.try_reserve_staging_and_inodes(
            bytes,
            SINGLE_FILE_STAGING_OVERHEAD_INODES,
            available_bytes,
            None,
            share_fs_with_outboard,
        )?;
        Ok(sp)
    }

    /// Atomically enforce BOTH free-space floor AND free-inode floor across concurrent transfers
    /// (including shared-FS sender outboards) under one lock (`INV-PERF-03`).
    pub fn try_reserve_staging_and_inodes(
        &self,
        bytes: u64,
        inodes: u64,
        available_bytes: u64,
        available_inodes: Option<u64>,
        share_fs_with_outboard: bool,
    ) -> Result<(StagingSpacePermit, InodeReservationPermit), TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let existing_bytes = if share_fs_with_outboard {
            c.staging_bytes.saturating_add(c.outboard_bytes)
        } else {
            c.staging_bytes
        };
        crate::check_space_budget(
            available_bytes,
            bytes,
            existing_bytes,
            self.inner.cfg.min_free_space_bytes,
        )?;
        if let Some(avail_inodes) = available_inodes {
            let existing_inodes = if share_fs_with_outboard {
                c.staging_inodes.saturating_add(c.outboard_inodes)
            } else {
                c.staging_inodes
            };
            crate::check_inode_budget(
                avail_inodes,
                inodes,
                existing_inodes,
                self.inner.cfg.min_free_inodes,
            )?;
        }
        let next_bytes = c.staging_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_staging_bytes > 0 && next_bytes > self.inner.cfg.max_staging_bytes {
            return Err(TransferError::BudgetExceeded("max_staging_bytes limit reached".into()));
        }
        let next_inodes = c.staging_inodes.checked_add(inodes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging inode reservation overflow".into())
        })?;
        c.staging_bytes = next_bytes;
        c.staging_inodes = next_inodes;
        Ok((
            StagingSpacePermit { inner: self.inner.clone(), bytes },
            InodeReservationPermit { inner: self.inner.clone(), inodes, is_outboard: false },
        ))
    }

    pub fn try_reserve_outboard_bytes(&self, bytes: u64) -> Result<OutboardSpacePermit, TransferError> {
        self.reserve_outboard_inner(bytes, None, false)
    }

    pub fn try_reserve_outboard_with_space(
        &self,
        bytes: u64,
        available_bytes: u64,
        share_fs_with_staging: bool,
    ) -> Result<OutboardSpacePermit, TransferError> {
        self.reserve_outboard_inner(bytes, Some(available_bytes), share_fs_with_staging)
    }

    fn reserve_outboard_inner(
        &self,
        bytes: u64,
        available_bytes: Option<u64>,
        share_fs_with_staging: bool,
    ) -> Result<OutboardSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if let Some(avail) = available_bytes {
            let existing = if share_fs_with_staging {
                c.outboard_bytes.saturating_add(c.staging_bytes)
            } else {
                c.outboard_bytes
            };
            crate::check_space_budget(avail, bytes, existing, self.inner.cfg.min_free_space_bytes)?;
        }
        let next = c.outboard_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("outboard byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_outboard_bytes > 0 && next > self.inner.cfg.max_outboard_bytes {
            return Err(TransferError::BudgetExceeded("max_outboard_bytes limit reached".into()));
        }
        let next_inodes = c.outboard_inodes.checked_add(OUTBOARD_TEMP_INODES).ok_or_else(|| {
            TransferError::BudgetExceeded("outboard inode reservation overflow".into())
        })?;
        c.outboard_bytes = next;
        c.outboard_inodes = next_inodes;
        Ok(OutboardSpacePermit { inner: self.inner.clone(), bytes, inodes: OUTBOARD_TEMP_INODES })
    }

    pub fn try_reserve_manifest_memory(
        &self,
        bytes: usize,
    ) -> Result<ManifestMemoryPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c.manifest_memory_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("manifest memory reservation overflow".into())
        })?;
        if next > self.inner.cfg.max_manifest_memory_bytes {
            return Err(TransferError::BudgetExceeded(
                "max_manifest_memory_bytes limit reached".into(),
            ));
        }
        c.manifest_memory_bytes = next;
        Ok(ManifestMemoryPermit { inner: self.inner.clone(), bytes })
    }

    pub fn try_reserve_buffer_bytes(&self, bytes: usize) -> Result<BufferPoolPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c.buffer_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("buffer pool reservation overflow".into())
        })?;
        if next > self.inner.cfg.max_stream_buffer_bytes {
            return Err(TransferError::BudgetExceeded("max_stream_buffer_bytes limit reached".into()));
        }
        c.buffer_bytes = next;
        Ok(BufferPoolPermit { inner: self.inner.clone(), bytes })
    }

    pub fn try_acquire_hash_worker(&self) -> Result<HashWorkerPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.hash_workers >= self.inner.cfg.max_hash_workers {
            return Err(TransferError::BudgetExceeded("max_hash_workers limit reached".into()));
        }
        c.hash_workers += 1;
        Ok(HashWorkerPermit { inner: self.inner.clone() })
    }

    pub fn try_acquire_open_file(&self) -> Result<OpenFilePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.open_files >= self.inner.cfg.max_open_files {
            return Err(TransferError::BudgetExceeded("max_open_files limit reached".into()));
        }
        c.open_files += 1;
        Ok(OpenFilePermit { inner: self.inner.clone() })
    }
}
