use std::collections::BTreeMap;
use std::sync::Arc;

use dropsite_identity::DeviceId;

use crate::budget::BudgetInner;

fn dec_peer_map(map: &mut BTreeMap<DeviceId, usize>, peer: &DeviceId) {
    if let Some(v) = map.get_mut(peer) {
        *v = v.saturating_sub(1);
        if *v == 0 {
            map.remove(peer);
        }
    }
}

pub struct ConnectionPermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.connections = c.connections.saturating_sub(1);
    }
}

pub struct StreamAdmissionPermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) peer: DeviceId,
}
impl Drop for StreamAdmissionPermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.pre_offer_streams = c.pre_offer_streams.saturating_sub(1);
        dec_peer_map(&mut c.pre_offer_streams_by_peer, &self.peer);
    }
}

pub struct PendingOfferPermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) peer: DeviceId,
}
impl Drop for PendingOfferPermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.pending_offers = c.pending_offers.saturating_sub(1);
        dec_peer_map(&mut c.pending_offers_by_peer, &self.peer);
    }
}

pub struct ActiveTransferPermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl Drop for ActiveTransferPermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.active_transfers = c.active_transfers.saturating_sub(1);
    }
}

pub struct StagingSpacePermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: u64,
}
impl Drop for StagingSpacePermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.staging_bytes = c.staging_bytes.saturating_sub(self.bytes);
    }
}

pub struct OutboardSpacePermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: u64,
}
impl Drop for OutboardSpacePermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.outboard_bytes = c.outboard_bytes.saturating_sub(self.bytes);
    }
}

pub struct BufferPoolPermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: usize,
}
impl BufferPoolPermit {
    /// Exact application-owned buffer capacity reserved by this permit (`INV-PERF-03`).
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}
impl Drop for BufferPoolPermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.buffer_bytes = c.buffer_bytes.saturating_sub(self.bytes);
    }
}

pub struct HashWorkerPermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl Drop for HashWorkerPermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.hash_workers = c.hash_workers.saturating_sub(1);
    }
}

pub struct OpenFilePermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl OpenFilePermit {
    /// Acquire a temporary sibling handle permit from the same `ResourceBudgetManager`
    /// (used for bounded OS probe handles such as Windows `FILE_FLAG_OPEN_REPARSE_POINT` checks).
    #[allow(dead_code)]
    pub(crate) fn try_acquire_sibling(&self) -> Result<Self, crate::TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.open_files >= self.inner.cfg.max_open_files {
            return Err(crate::TransferError::BudgetExceeded(
                "max_open_files limit reached".into(),
            ));
        }
        c.open_files += 1;
        Ok(Self {
            inner: self.inner.clone(),
        })
    }
}
impl Drop for OpenFilePermit {
    fn drop(&mut self) {
        let mut c = self.inner.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.open_files = c.open_files.saturating_sub(1);
    }
}
