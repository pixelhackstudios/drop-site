use crate::TransferError;
use crate::durability::MAX_FINALIZE_RECORD_BYTES;

/// Conservative preflight metadata-overhead heuristic per folder entry (not a universal FS bound;
/// runtime `ENOSPC`/`EDQUOT` is still handled fail-closed).
pub const METADATA_OVERHEAD_BYTES_PER_ENTRY: u64 = 4096;

/// Exact peak simultaneously allocated staging inodes for a single-file transfer:
/// `<staging_key>` dir + `staging.lock` + `payload.part` + `finalize.cbor` + `finalize.tmp`.
pub const SINGLE_FILE_STAGING_OVERHEAD_INODES: u64 = 5;

/// Exact peak simultaneously allocated staging inodes for a folder transfer (beyond payload tree):
/// `<staging_key>` dir + `staging.lock` + `payload-tree` + `manifest.cbor` + `manifest.tmp` +
/// `finalize.cbor` + `finalize.tmp`.
pub const FOLDER_STAGING_OVERHEAD_INODES: u64 = 7;

/// Peak anonymous temporary file inode held by an active sender `DiskBackedOutboard`.
pub const OUTBOARD_TEMP_INODES: u64 = 1;

pub const DEFAULT_MAX_FOLDER_ENTRIES: u64 = 100_000;
pub const DEFAULT_MAX_FOLDER_DEPTH: usize = 64;
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_MANIFEST_MEMORY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MIN_FREE_INODES: u64 = 1024;

/// Persistent pinned directory handles owned by each `ConfinedReceiveRoot` (`root_dir` + `staging_dir`).
pub const PERSISTENT_RECEIVE_ROOT_HANDLES: usize = 2;

/// Maximum simultaneous OS handles held by a single emergency cleanup operation
/// (`coord_lock` + `transfer_dir` + `payload-tree` root + hand-over-hand/enumerator pair).
pub const MAX_CLEANUP_HANDLES_PER_OP: usize = 5;

/// Bounded per-root emergency cleanup handle allowance (`P1-04`), kept separate from
/// `TransferBudgetConfig::max_open_files` so cleanup never deadlocks when transfer handles saturate.
pub const DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferBudgetConfig {
    pub max_connections: usize,
    pub max_pre_offer_streams: usize,
    pub max_pre_offer_streams_per_peer: usize,
    pub max_pending_offers: usize,
    pub max_pending_offers_per_peer: usize,
    pub max_outbound_preparations: usize,
    pub max_concurrent_transfers: usize,
    pub max_stream_buffer_bytes: usize,
    /// Hard aggregate cap for staging disk reservations (0 = bounded only by `min_free_space_bytes`).
    pub max_staging_bytes: u64,
    /// Hard aggregate cap for sender temp outboard reservations (0 = bounded by `min_free_space_bytes`).
    pub max_outboard_bytes: u64,
    pub min_free_space_bytes: u64,
    pub max_hash_workers: usize,
    pub max_open_files: usize,
    /// Configurable per-folder entry cap (`file_count + dir_count`; not a payload-byte cap).
    pub max_folder_entries: u64,
    pub max_folder_depth: usize,
    pub max_manifest_bytes: usize,
    /// Aggregate global working-set RAM cap across concurrent folder manifests & scan/decode indexes.
    pub max_manifest_memory_bytes: usize,
    /// Safety floor of unreserved free inodes retained on Unix filesystems reporting fixed inode pools.
    pub min_free_inodes: u64,
}

impl Default for TransferBudgetConfig {
    fn default() -> Self {
        Self {
            max_connections: 32,
            max_pre_offer_streams: 32,
            max_pre_offer_streams_per_peer: 8,
            max_pending_offers: 16,
            max_pending_offers_per_peer: 4,
            max_outbound_preparations: 4,
            max_concurrent_transfers: 4,
            max_stream_buffer_bytes: 16 * 1024 * 1024,
            max_staging_bytes: 0,
            max_outboard_bytes: 0,
            min_free_space_bytes: 256 * 1024 * 1024,
            max_hash_workers: 2,
            max_open_files: 32,
            max_folder_entries: DEFAULT_MAX_FOLDER_ENTRIES,
            max_folder_depth: DEFAULT_MAX_FOLDER_DEPTH,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_manifest_memory_bytes: DEFAULT_MAX_MANIFEST_MEMORY_BYTES,
            min_free_inodes: DEFAULT_MIN_FREE_INODES,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub active_connections: usize,
    pub active_pre_offer_streams: usize,
    pub active_pending_offers: usize,
    pub active_outbound_preparations: usize,
    pub active_transfers: usize,
    pub reserved_buffer_bytes: usize,
    pub reserved_staging_bytes: u64,
    /// Already allocated dormant staging restored after a process restart.
    pub retained_staging_bytes: u64,
    pub reserved_outboard_bytes: u64,
    pub reserved_manifest_memory_bytes: usize,
    pub reserved_staging_inodes: u64,
    pub retained_staging_inodes: u64,
    pub reserved_outboard_inodes: u64,
    pub active_hash_workers: usize,
    pub active_open_files: usize,
}

/// Checked exact peak inode requirement for staging a folder transfer (`file_count + dir_count + 7`).
pub fn folder_required_inodes(file_count: u64, dir_count: u64) -> Result<u64, TransferError> {
    file_count
        .checked_add(dir_count)
        .and_then(|n| n.checked_add(FOLDER_STAGING_OVERHEAD_INODES))
        .ok_or_else(|| TransferError::BudgetExceeded("folder inode requirement overflow".into()))
}

/// Checked preflight staging-byte estimate including payload bytes, heuristic metadata overhead,
/// persisted `manifest.cbor` + per-file 32-byte roots, and `finalize.cbor`.
pub fn folder_estimated_staging_bytes(
    total_bytes: u64,
    file_count: u64,
    dir_count: u64,
    manifest_bytes: u64,
) -> Result<u64, TransferError> {
    let entries = file_count
        .checked_add(dir_count)
        .ok_or_else(|| TransferError::BudgetExceeded("folder entry count overflow".into()))?;
    let meta_bytes = entries
        .checked_mul(METADATA_OVERHEAD_BYTES_PER_ENTRY)
        .ok_or_else(|| {
            TransferError::BudgetExceeded("folder metadata byte estimate overflow".into())
        })?;
    let root_list_bytes = file_count
        .checked_mul(32)
        .ok_or_else(|| TransferError::BudgetExceeded("folder root list byte overflow".into()))?;
    total_bytes
        .checked_add(meta_bytes)
        .and_then(|v| v.checked_add(manifest_bytes))
        .and_then(|v| v.checked_add(root_list_bytes))
        .and_then(|v| v.checked_add(MAX_FINALIZE_RECORD_BYTES as u64))
        .ok_or_else(|| {
            TransferError::BudgetExceeded("folder staging byte estimate overflow".into())
        })
}
