#![deny(unsafe_code)]

//! Transport-independent single-file transfer domain logic, validation, resource budgets,
//! pre-offer source pinning, and filesystem abstractions (`MODULARITY.md`, `INVARIANTS.md`).
//!
//! Zero networking/transport dependencies (`iroh`, `quinn`) and zero GUI dependencies.
//!
//! `unsafe` policy (`SECURITY.md` §4): zero `unsafe` on Linux/Unix (uses safe `rustix`).
//! Isolated, documented `#[allow(unsafe_code)]` FFI wrappers are used ONLY for Windows
//! OS primitives (`GetFileInformationByHandle`, `GetDiskFreeSpaceExW`) where no safe std
//! equivalent exists.

pub mod budget;
mod budget_permits;
pub mod fs;
pub mod metadata;
pub mod path_guard;
pub mod source_pin;

use thiserror::Error;

pub use budget::{
    ActiveTransferPermit, BudgetSnapshot, BufferPoolPermit, ConnectionPermit, HashWorkerPermit,
    OpenFilePermit, OutboardSpacePermit, PendingOfferPermit, ResourceBudgetManager,
    StagingSpacePermit, StreamAdmissionPermit, TransferBudgetConfig,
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
    #[error("unsupported source file type: {0}")]
    UnsupportedSourceType(String),
    #[error("filesystem error: {0}")]
    Io(String),
    #[error("platform capability unavailable: {0}")]
    UnsupportedPlatform(String),
}
