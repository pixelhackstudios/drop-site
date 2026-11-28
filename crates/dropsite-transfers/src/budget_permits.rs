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
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.connections = c.connections.saturating_sub(1);
    }
}

pub struct StreamAdmissionPermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) peer: DeviceId,
}
impl Drop for StreamAdmissionPermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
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
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.pending_offers = c.pending_offers.saturating_sub(1);
        dec_peer_map(&mut c.pending_offers_by_peer, &self.peer);
    }
}

pub struct OutboundPrepPermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl Drop for OutboundPrepPermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.outbound_preparations = c.outbound_preparations.saturating_sub(1);
    }
}

pub struct ActiveTransferPermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl Drop for ActiveTransferPermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.active_transfers = c.active_transfers.saturating_sub(1);
    }
}

pub struct StagingSpacePermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: u64,
    pub(crate) inodes: u64,
}

/// Charges a dormant stage against profile quotas while excluding its already
/// allocated blocks from fresh free-space calculations.
pub struct RetainedStagingPermit {
    pub(crate) inner: Option<Arc<BudgetInner>>,
    pub(crate) bytes: u64,
    pub(crate) inodes: u64,
}

impl RetainedStagingPermit {
    pub fn activate(mut self) -> StagingSpacePermit {
        let inner = self
            .inner
            .take()
            .expect("retained permit already activated");
        {
            let mut c = inner.counters.lock().expect("budget lock poisoned");
            c.retained_staging_bytes -= self.bytes;
            c.retained_staging_inodes -= self.inodes;
        }
        StagingSpacePermit {
            inner,
            bytes: self.bytes,
            inodes: self.inodes,
        }
    }
}

impl Drop for RetainedStagingPermit {
    fn drop(&mut self) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        let mut c = inner.counters.lock().expect("budget lock poisoned");
        c.retained_staging_bytes -= self.bytes;
        c.retained_staging_inodes -= self.inodes;
        c.staging_bytes -= self.bytes;
        c.staging_inodes -= self.inodes;
    }
}
impl StagingSpacePermit {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn inodes(&self) -> u64 {
        self.inodes
    }
}
impl Drop for StagingSpacePermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.staging_bytes = c.staging_bytes.saturating_sub(self.bytes);
        c.staging_inodes = c.staging_inodes.saturating_sub(self.inodes);
    }
}

pub struct OutboardSpacePermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: u64,
    pub(crate) inodes: u64,
}
impl OutboardSpacePermit {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn inodes(&self) -> u64 {
        self.inodes
    }
}
impl Drop for OutboardSpacePermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.outboard_bytes = c.outboard_bytes.saturating_sub(self.bytes);
        c.outboard_inodes = c.outboard_inodes.saturating_sub(self.inodes);
    }
}

/// RAII reservation of aggregate manifest/scan working-set RAM (`INV-PERF-02`, `INV-PERF-03`).
pub struct ManifestMemoryPermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: usize,
}
impl ManifestMemoryPermit {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Atomically grow this reservation under the owning `ResourceBudgetManager`'s global cap.
    pub fn try_grow(&mut self, additional_bytes: usize) -> Result<(), crate::TransferError> {
        if additional_bytes == 0 {
            return Ok(());
        }
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        let next = c
            .manifest_memory_bytes
            .checked_add(additional_bytes)
            .ok_or_else(|| {
                crate::TransferError::BudgetExceeded("manifest memory reservation overflow".into())
            })?;
        if next > self.inner.cfg.max_manifest_memory_bytes {
            return Err(crate::TransferError::BudgetExceeded(
                "max_manifest_memory_bytes limit reached".into(),
            ));
        }
        let next_self = self.bytes.checked_add(additional_bytes).ok_or_else(|| {
            crate::TransferError::BudgetExceeded("manifest permit byte overflow".into())
        })?;
        c.manifest_memory_bytes = next;
        c.peak_manifest_memory_bytes = c.peak_manifest_memory_bytes.max(next);
        self.bytes = next_self;
        Ok(())
    }

    /// Release excess reserved bytes back to the owning `ResourceBudgetManager` without dropping
    /// the permit (used when shrinking transient encode/decode scratch down to retained buffers).
    pub fn shrink_to(&mut self, target_bytes: usize) {
        if target_bytes >= self.bytes {
            return;
        }
        let release = self.bytes - target_bytes;
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.manifest_memory_bytes = c.manifest_memory_bytes.saturating_sub(release);
        self.bytes = target_bytes;
    }
}
impl std::fmt::Debug for ManifestMemoryPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestMemoryPermit")
            .field("bytes", &self.bytes)
            .finish()
    }
}
impl Drop for ManifestMemoryPermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.manifest_memory_bytes = c.manifest_memory_bytes.saturating_sub(self.bytes);
    }
}

pub struct BufferPoolPermit {
    pub(crate) inner: Arc<BudgetInner>,
    pub(crate) bytes: usize,
}
impl BufferPoolPermit {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}
impl Drop for BufferPoolPermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.buffer_bytes = c.buffer_bytes.saturating_sub(self.bytes);
    }
}

pub struct HashWorkerPermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl Drop for HashWorkerPermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.hash_workers = c.hash_workers.saturating_sub(1);
    }
}

pub struct OpenFilePermit {
    pub(crate) inner: Arc<BudgetInner>,
}
impl OpenFilePermit {
    #[allow(dead_code)]
    pub(crate) fn try_acquire_sibling(&self) -> Result<Self, crate::TransferError> {
        let mut c = self.inner.counters.lock().expect("budget lock poisoned");
        if c.open_files >= self.inner.cfg.max_open_files {
            return Err(crate::TransferError::BudgetExceeded(
                "max_open_files limit reached".into(),
            ));
        }
        c.open_files += 1;
        c.peak_open_files = c.peak_open_files.max(c.open_files);
        Ok(Self {
            inner: self.inner.clone(),
        })
    }
}
impl Drop for OpenFilePermit {
    fn drop(&mut self) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.open_files = c.open_files.saturating_sub(1);
    }
}
