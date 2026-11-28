use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use dropsite_identity::DeviceId;

use crate::TransferError;

pub use crate::budget_config::{
    BudgetSnapshot, DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE, DEFAULT_MAX_FOLDER_DEPTH,
    DEFAULT_MAX_FOLDER_ENTRIES, DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_MANIFEST_MEMORY_BYTES,
    DEFAULT_MIN_FREE_INODES, FOLDER_STAGING_OVERHEAD_INODES, MAX_CLEANUP_HANDLES_PER_OP,
    METADATA_OVERHEAD_BYTES_PER_ENTRY, OUTBOARD_TEMP_INODES, PERSISTENT_RECEIVE_ROOT_HANDLES,
    SINGLE_FILE_STAGING_OVERHEAD_INODES, TransferBudgetConfig, folder_estimated_staging_bytes,
    folder_required_inodes,
};
pub use crate::budget_permits::{
    ActiveTransferPermit, BufferPoolPermit, ConnectionPermit, HashWorkerPermit,
    ManifestMemoryPermit, OpenFilePermit, OutboardSpacePermit, OutboundPrepPermit,
    PendingOfferPermit, RetainedStagingPermit, StagingSpacePermit, StreamAdmissionPermit,
};

#[derive(Default)]
pub(crate) struct BudgetCounters {
    pub connections: usize,
    pub pre_offer_streams: usize,
    pub pre_offer_streams_by_peer: BTreeMap<DeviceId, usize>,
    pub pending_offers: usize,
    pub pending_offers_by_peer: BTreeMap<DeviceId, usize>,
    pub outbound_preparations: usize,
    pub active_transfers: usize,
    pub buffer_bytes: usize,
    pub staging_bytes: u64,
    pub retained_staging_bytes: u64,
    pub outboard_bytes: u64,
    pub manifest_memory_bytes: usize,
    pub peak_manifest_memory_bytes: usize,
    pub staging_inodes: u64,
    pub retained_staging_inodes: u64,
    pub outboard_inodes: u64,
    pub hash_workers: usize,
    pub open_files: usize,
    pub peak_open_files: usize,
}

pub(crate) struct BudgetInner {
    pub cfg: TransferBudgetConfig,
    pub counters: Mutex<BudgetCounters>,
}

/// Global aggregate resource budget manager (`INV-PERF-03`) issuing worker-owned RAII permits.
#[derive(Clone)]
pub struct ResourceBudgetManager {
    pub(crate) inner: Arc<BudgetInner>,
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
            active_outbound_preparations: c.outbound_preparations,
            active_transfers: c.active_transfers,
            reserved_buffer_bytes: c.buffer_bytes,
            reserved_staging_bytes: c.staging_bytes,
            retained_staging_bytes: c.retained_staging_bytes,
            reserved_outboard_bytes: c.outboard_bytes,
            reserved_manifest_memory_bytes: c.manifest_memory_bytes,
            reserved_staging_inodes: c.staging_inodes,
            retained_staging_inodes: c.retained_staging_inodes,
            reserved_outboard_inodes: c.outboard_inodes,
            active_hash_workers: c.hash_workers,
            active_open_files: c.open_files,
        }
    }

    pub fn try_acquire_connection(&self) -> Result<ConnectionPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.connections >= self.inner.cfg.max_connections {
            return Err(TransferError::BudgetExceeded(
                "max_connections limit reached".into(),
            ));
        }
        c.connections += 1;
        Ok(ConnectionPermit {
            inner: self.inner.clone(),
        })
    }

    pub fn try_acquire_pre_offer_stream(
        &self,
        peer: DeviceId,
    ) -> Result<StreamAdmissionPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.pre_offer_streams >= self.inner.cfg.max_pre_offer_streams {
            return Err(TransferError::BudgetExceeded(
                "max_pre_offer_streams limit reached".into(),
            ));
        }
        if c.pre_offer_streams_by_peer.get(&peer).copied().unwrap_or(0)
            >= self.inner.cfg.max_pre_offer_streams_per_peer
        {
            return Err(TransferError::BudgetExceeded(
                "max_pre_offer_streams_per_peer limit reached".into(),
            ));
        }
        c.pre_offer_streams += 1;
        *c.pre_offer_streams_by_peer.entry(peer).or_insert(0) += 1;
        Ok(StreamAdmissionPermit {
            inner: self.inner.clone(),
            peer,
        })
    }

    pub fn try_acquire_pending_offer(
        &self,
        peer: DeviceId,
    ) -> Result<PendingOfferPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.pending_offers >= self.inner.cfg.max_pending_offers {
            return Err(TransferError::BudgetExceeded(
                "max_pending_offers limit reached".into(),
            ));
        }
        if c.pending_offers_by_peer.get(&peer).copied().unwrap_or(0)
            >= self.inner.cfg.max_pending_offers_per_peer
        {
            return Err(TransferError::BudgetExceeded(
                "max_pending_offers_per_peer limit reached".into(),
            ));
        }
        c.pending_offers += 1;
        *c.pending_offers_by_peer.entry(peer).or_insert(0) += 1;
        Ok(PendingOfferPermit {
            inner: self.inner.clone(),
            peer,
        })
    }

    pub fn try_acquire_outbound_preparation(&self) -> Result<OutboundPrepPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.outbound_preparations >= self.inner.cfg.max_outbound_preparations {
            return Err(TransferError::BudgetExceeded(
                "max_outbound_preparations limit reached".into(),
            ));
        }
        c.outbound_preparations += 1;
        Ok(OutboundPrepPermit {
            inner: self.inner.clone(),
        })
    }

    pub fn try_acquire_active_transfer(&self) -> Result<ActiveTransferPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.active_transfers >= self.inner.cfg.max_concurrent_transfers {
            return Err(TransferError::BudgetExceeded(
                "max_concurrent_transfers limit reached".into(),
            ));
        }
        c.active_transfers += 1;
        Ok(ActiveTransferPermit {
            inner: self.inner.clone(),
        })
    }

    pub fn peak_manifest_memory_bytes(&self) -> usize {
        self.inner
            .counters
            .lock()
            .expect("budget lock poisoned")
            .peak_manifest_memory_bytes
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
        c.peak_manifest_memory_bytes = c.peak_manifest_memory_bytes.max(next);
        Ok(ManifestMemoryPermit {
            inner: self.inner.clone(),
            bytes,
        })
    }

    pub fn try_reserve_buffer_bytes(
        &self,
        bytes: usize,
    ) -> Result<BufferPoolPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c.buffer_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("buffer pool reservation overflow".into())
        })?;
        if next > self.inner.cfg.max_stream_buffer_bytes {
            return Err(TransferError::BudgetExceeded(
                "max_stream_buffer_bytes limit reached".into(),
            ));
        }
        c.buffer_bytes = next;
        Ok(BufferPoolPermit {
            inner: self.inner.clone(),
            bytes,
        })
    }

    pub fn try_acquire_hash_worker(&self) -> Result<HashWorkerPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.hash_workers >= self.inner.cfg.max_hash_workers {
            return Err(TransferError::BudgetExceeded(
                "max_hash_workers limit reached".into(),
            ));
        }
        c.hash_workers += 1;
        Ok(HashWorkerPermit {
            inner: self.inner.clone(),
        })
    }

    pub fn peak_open_files(&self) -> usize {
        self.inner
            .counters
            .lock()
            .expect("budget lock poisoned")
            .peak_open_files
    }

    pub fn try_acquire_open_file(&self) -> Result<OpenFilePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.open_files >= self.inner.cfg.max_open_files {
            return Err(TransferError::BudgetExceeded(
                "max_open_files limit reached".into(),
            ));
        }
        c.open_files += 1;
        c.peak_open_files = c.peak_open_files.max(c.open_files);
        Ok(OpenFilePermit {
            inner: self.inner.clone(),
        })
    }
}
