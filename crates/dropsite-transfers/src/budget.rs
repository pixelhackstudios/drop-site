use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use dropsite_identity::DeviceId;

use crate::TransferError;

pub use crate::budget_permits::{
    ActiveTransferPermit, BufferPoolPermit, ConnectionPermit, HashWorkerPermit, OpenFilePermit,
    OutboardSpacePermit, PendingOfferPermit, StagingSpacePermit, StreamAdmissionPermit,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferBudgetConfig {
    pub max_connections: usize,
    pub max_pre_offer_streams: usize,
    pub max_pre_offer_streams_per_peer: usize,
    pub max_pending_offers: usize,
    pub max_pending_offers_per_peer: usize,
    pub max_concurrent_transfers: usize,
    pub max_stream_buffer_bytes: usize,
    /// Hard aggregate cap for staging disk reservations (0 = bounded only by `min_free_space_bytes`).
    pub max_staging_bytes: u64,
    /// Hard aggregate cap for sender temp outboard reservations (0 = bounded by `min_free_space_bytes`).
    pub max_outboard_bytes: u64,
    pub min_free_space_bytes: u64,
    pub max_hash_workers: usize,
    pub max_open_files: usize,
}

impl Default for TransferBudgetConfig {
    fn default() -> Self {
        Self {
            max_connections: 32,
            max_pre_offer_streams: 32,
            max_pre_offer_streams_per_peer: 8,
            max_pending_offers: 16,
            max_pending_offers_per_peer: 4,
            max_concurrent_transfers: 4,
            max_stream_buffer_bytes: 16 * 1024 * 1024,
            max_staging_bytes: 0,
            max_outboard_bytes: 0,
            min_free_space_bytes: 256 * 1024 * 1024,
            max_hash_workers: 2,
            max_open_files: 32,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub active_connections: usize,
    pub active_pre_offer_streams: usize,
    pub active_pending_offers: usize,
    pub active_transfers: usize,
    pub reserved_buffer_bytes: usize,
    pub reserved_staging_bytes: u64,
    pub reserved_outboard_bytes: u64,
    pub active_hash_workers: usize,
    pub active_open_files: usize,
}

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
    pub hash_workers: usize,
    pub open_files: usize,
}

pub(crate) struct BudgetInner {
    pub cfg: TransferBudgetConfig,
    pub counters: Mutex<BudgetCounters>,
}

/// Global aggregate resource budget manager (`INV-PERF-03`) issuing worker-owned RAII permits.
/// Every permit releases its reservation strictly in `Drop`, preventing leaks across early returns,
/// timeouts, cancellations, `spawn_blocking` workers, and panics.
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

    pub fn try_acquire_pre_offer_stream(
        &self,
        peer: DeviceId,
    ) -> Result<StreamAdmissionPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.pre_offer_streams >= self.inner.cfg.max_pre_offer_streams {
            return Err(TransferError::BudgetExceeded("max_pre_offer_streams limit reached".into()));
        }
        let peer_cnt = c.pre_offer_streams_by_peer.get(&peer).copied().unwrap_or(0);
        if peer_cnt >= self.inner.cfg.max_pre_offer_streams_per_peer {
            return Err(TransferError::BudgetExceeded(
                "max_pre_offer_streams_per_peer limit reached".into(),
            ));
        }
        c.pre_offer_streams += 1;
        *c.pre_offer_streams_by_peer.entry(peer).or_insert(0) += 1;
        Ok(StreamAdmissionPermit { inner: self.inner.clone(), peer })
    }

    pub fn try_acquire_pending_offer(
        &self,
        peer: DeviceId,
    ) -> Result<PendingOfferPermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.pending_offers >= self.inner.cfg.max_pending_offers {
            return Err(TransferError::BudgetExceeded("max_pending_offers limit reached".into()));
        }
        let peer_cnt = c.pending_offers_by_peer.get(&peer).copied().unwrap_or(0);
        if peer_cnt >= self.inner.cfg.max_pending_offers_per_peer {
            return Err(TransferError::BudgetExceeded(
                "max_pending_offers_per_peer limit reached".into(),
            ));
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

    /// Atomically enforce the free-space floor against existing aggregate reservations (including
    /// sender outboards when sharing the same filesystem) and optional `max_staging_bytes`.
    pub fn try_reserve_staging_with_space(
        &self,
        bytes: u64,
        available_bytes: u64,
        share_fs_with_outboard: bool,
    ) -> Result<StagingSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let existing = if share_fs_with_outboard {
            c.staging_bytes.saturating_add(c.outboard_bytes)
        } else {
            c.staging_bytes
        };
        crate::check_space_budget(
            available_bytes,
            bytes,
            existing,
            self.inner.cfg.min_free_space_bytes,
        )?;
        let next = c.staging_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("staging byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_staging_bytes > 0 && next > self.inner.cfg.max_staging_bytes {
            return Err(TransferError::BudgetExceeded("max_staging_bytes limit reached".into()));
        }
        c.staging_bytes = next;
        Ok(StagingSpacePermit { inner: self.inner.clone(), bytes })
    }

    pub fn try_reserve_outboard_bytes(&self, bytes: u64) -> Result<OutboardSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c.outboard_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("outboard byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_outboard_bytes > 0 && next > self.inner.cfg.max_outboard_bytes {
            return Err(TransferError::BudgetExceeded("max_outboard_bytes limit reached".into()));
        }
        c.outboard_bytes = next;
        Ok(OutboardSpacePermit { inner: self.inner.clone(), bytes })
    }

    /// Atomically enforce the free-space floor for sender disk-backed outboard reservations,
    /// accounting for receiver staging reservations when sharing the same filesystem.
    pub fn try_reserve_outboard_with_space(
        &self,
        bytes: u64,
        available_bytes: u64,
        share_fs_with_staging: bool,
    ) -> Result<OutboardSpacePermit, TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let existing = if share_fs_with_staging {
            c.outboard_bytes.saturating_add(c.staging_bytes)
        } else {
            c.outboard_bytes
        };
        crate::check_space_budget(
            available_bytes,
            bytes,
            existing,
            self.inner.cfg.min_free_space_bytes,
        )?;
        let next = c.outboard_bytes.checked_add(bytes).ok_or_else(|| {
            TransferError::BudgetExceeded("outboard byte reservation overflow".into())
        })?;
        if self.inner.cfg.max_outboard_bytes > 0 && next > self.inner.cfg.max_outboard_bytes {
            return Err(TransferError::BudgetExceeded("max_outboard_bytes limit reached".into()));
        }
        c.outboard_bytes = next;
        Ok(OutboardSpacePermit { inner: self.inner.clone(), bytes })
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
