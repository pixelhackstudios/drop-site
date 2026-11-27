#![deny(unsafe_code)]

//! Transport-independent single-file transfer domain logic, validation, resource budgets,
//! pre-offer source pinning, disk-backed Bao verified streaming, pinned-handle filesystem
//! confinement, and crash-safe atomic no-clobber finalization (`MODULARITY.md`, `INVARIANTS.md`).
//!
//! Zero networking/transport dependencies (`iroh`, `quinn`) and zero GUI dependencies.
//!
//! `unsafe` policy (`SECURITY.md` §4): zero `unsafe` on Linux (uses safe `rustix` + `cap-std`).
//! Isolated, documented `#[allow(unsafe_code)]` FFI wrappers are used ONLY for macOS
//! (`renameatx_np`, `F_FULLFSYNC`) and Windows (`GetFileInformationByHandle`,
//! `GetDiskFreeSpaceExW`, `GetVolumePathNameW`, `FlushFileBuffers`, `SetFileInformationByHandle`).

mod bao_slab;
pub mod bao_stream;
pub mod budget;
mod budget_permits;
pub mod confinement;
pub mod durability;
pub mod fs;
pub mod metadata;
pub mod path_guard;
mod platform;
pub mod source_pin;

use thiserror::Error;

pub use bao_stream::{
    DEFAULT_SLAB_BYTES, DiskBackedOutboard, stream_recv_verified, stream_send_verified,
};
pub use budget::{
    ActiveTransferPermit, BudgetSnapshot, BufferPoolPermit, ConnectionPermit, HashWorkerPermit,
    OpenFilePermit, OutboardSpacePermit, PendingOfferPermit, ResourceBudgetManager,
    StagingSpacePermit, StreamAdmissionPermit, TransferBudgetConfig,
};
pub use confinement::{ConfinedReceiveRoot, STAGING_DIR_NAME, StagedTransfer, candidate_name};
pub use durability::{
    FinalizationPhase, FinalizationRecord, FinalizeFaultHooks, FinalizeOutcome, RecoveryOutcome,
    finalize_transfer_durable, finalize_transfer_durable_with_hooks, recover_all_finalizing,
    recover_post_finalization_crash, stream_blake3_file,
};
pub use fs::{
    FileIdentity, FreeSpaceProvider, MockFreeSpaceProvider, OsFreeSpaceProvider,
    TransferDataSink, TransferDataSource, check_space_budget, same_filesystem,
};
pub use metadata::{BAO_BLOCK_SIZE, ValidatedSingleFileOffer, expected_outboard_bytes};
pub use path_guard::{ValidatedFileName, sanitize_terminal_text};
pub use source_pin::PinnedSourceFile;

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("invalid transfer filename: {0}")]
    InvalidFileName(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] dropsite_protocol::ProtocolError),
    #[error("resource budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("insufficient storage space: need {required} bytes (with {floor} floor), available {available} bytes")]
    InsufficientStorage {
        required: u64,
        floor: u64,
        available: u64,
    },
    #[error("source file integrity violation: {0}")]
    SourceMutated(String),
    #[error("verified streaming integrity mismatch: {0}")]
    IntegrityMismatch(String),
    #[error("transfer cancelled")]
    Cancelled,
    #[error("unsupported source file type: {0}")]
    UnsupportedSourceType(String),
    #[error("filesystem error: {0}")]
    Io(String),
    #[error("platform capability unavailable: {0}")]
    UnsupportedPlatform(String),
}
