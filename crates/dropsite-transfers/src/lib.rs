#![deny(unsafe_code)]

//! DropSite transfer validation, resource budgets, streaming Bao I/O, and filesystem safety.
//!
//! Strictly transport-independent (`MODULARITY.md`): zero dependencies on `iroh`, `quinn`,
//! `dropsite-transport`, or GUI crates. Linux implementation is 100% safe Rust; isolated
//! `#[allow(unsafe_code)]` FFI wrappers exist only on macOS/Windows per `SECURITY.md` §4.

mod bao_slab;
pub mod bao_stream;
mod bao_stream_shared;
pub mod budget;
mod budget_config;
mod budget_permits;
mod budget_storage;
mod confined_remove;
pub mod confinement;
mod dir_enum;
pub mod durability;
pub mod folder_confinement;
pub mod folder_durability;
mod folder_journal;
pub mod folder_manifest;
mod folder_manifest_accounting;
mod folder_manifest_decode;
mod folder_manifest_encode;
mod folder_recovery;
mod folder_recovery_manifest;
mod folder_recovery_tree;
mod folder_resume_catalog;
mod folder_resume_checkpoint;
mod folder_resume_payload;
mod folder_resume_segment;
mod folder_resume_send;
mod folder_resume_source;
mod folder_resume_stream;
pub mod folder_stream;
mod folder_stream_send;
pub mod fs;
pub mod metadata;
pub mod path_guard;
mod platform;
pub mod recovery;
mod recovery_scan;
mod resume_checkpoint;
mod resume_discard;
mod resume_fault;
mod resume_ownership;
mod resume_receive_capacity;
mod resume_sender;
mod resume_sender_records;
mod resume_store_fs;
mod resume_stream;
mod resume_verify;
mod source_dir_audit;
pub mod source_dir_pin;
pub mod source_pin;
mod staging_lock;

use thiserror::Error;

pub use bao_slab::{
    BlockingIoTracker, DEFAULT_SLAB_BYTES, OUTBOARD_SLAB_BYTES, RECEIVER_STREAM_BUFFER_BYTES,
    SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES, StreamIoFaultHooks,
};
pub use bao_stream::{
    DiskBackedOutboard, stream_recv_verified, stream_recv_verified_with_hooks,
    stream_send_resume_verified, stream_send_verified, stream_send_verified_with_hooks,
};
pub use budget::{
    ActiveTransferPermit, BudgetSnapshot, BufferPoolPermit, ConnectionPermit,
    DEFAULT_EMERGENCY_CLEANUP_HANDLE_ALLOWANCE, DEFAULT_MAX_FOLDER_DEPTH,
    DEFAULT_MAX_FOLDER_ENTRIES, DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_MANIFEST_MEMORY_BYTES,
    DEFAULT_MIN_FREE_INODES, FOLDER_STAGING_OVERHEAD_INODES, HashWorkerPermit,
    MAX_CLEANUP_HANDLES_PER_OP, METADATA_OVERHEAD_BYTES_PER_ENTRY, ManifestMemoryPermit,
    OUTBOARD_TEMP_INODES, OpenFilePermit, OutboardSpacePermit, OutboundPrepPermit,
    PERSISTENT_RECEIVE_ROOT_HANDLES, PendingOfferPermit, ResourceBudgetManager,
    RetainedStagingPermit, SINGLE_FILE_STAGING_OVERHEAD_INODES, StagingSpacePermit,
    StreamAdmissionPermit, TransferBudgetConfig, folder_estimated_staging_bytes,
    folder_required_inodes,
};
pub use confinement::{
    ConfinedReceiveRoot, MAX_COLLISION_SUFFIXES, STAGED_PAYLOAD_NAME, STAGING_COORD_LOCK_NAME,
    STAGING_DIR_NAME, STAGING_LOCK_NAME, StagedTransfer, candidate_name,
};
pub use durability::{
    CommitGuard, FinalizationPhase, FinalizationRecord, FinalizeFaultHooks, FinalizeOutcome,
    FolderFinalizationRecord, MAX_FINALIZE_RECORD_BYTES, StoredFinalizationRecord,
    finalize_transfer_durable, finalize_transfer_durable_guarded,
    finalize_transfer_durable_with_hooks, stream_blake3_file,
};
pub use folder_confinement::{
    STAGED_FOLDER_TREE_NAME, STAGED_MANIFEST_NAME, STAGED_MANIFEST_TMP_NAME, StagedFolderTransfer,
    persist_recovery_manifest,
};
pub use folder_durability::{
    finalize_folder_durable, finalize_folder_durable_guarded, finalize_folder_durable_with_hooks,
    finalize_resumed_folder_durable_guarded,
};
pub use folder_manifest::{
    BudgetedFolderManifest, BudgetedManifestChunk, CanonicalFolderManifest,
    CanonicalManifestEncoder, ENCODER_SCRATCH_BYTES, FIXED_DECODE_SCRATCH_BYTES, ManifestFileEntry,
    StreamingManifestDecoder, UNICODE_CASEFOLD_POLICY_VERSION, ValidatedFolderOffer,
    canonical_caseless_key, compute_manifest_digest, normalized_collision_path,
};
pub use folder_resume_catalog::{FolderResumeCatalog, FolderResumeCatalogWriter};
pub use folder_resume_checkpoint::{
    FolderResumeReceiverPreparation, FolderResumeReceiverRecord, load_folder_resume_receiver,
};
pub use folder_resume_payload::FolderResumePayload;
pub use folder_resume_send::FolderResumeSendFile;
pub use folder_resume_source::folder_source_identity_digest;
pub use folder_resume_stream::{
    stream_recv_folder_resume_initial, stream_send_folder_resume_initial,
    write_folder_resume_data_header,
};
pub use folder_stream::{
    FolderReceiveResult, FolderSendProgress, stream_recv_folder_verified,
    stream_send_folder_verified,
};
pub use fs::{
    FileIdentity, FreeSpaceProvider, MockFreeSpaceProvider, OsFreeSpaceProvider, TransferDataSink,
    TransferDataSource, check_inode_budget, check_space_budget, same_filesystem,
};
pub use metadata::{BAO_BLOCK_SIZE, ValidatedSingleFileOffer, expected_outboard_bytes};
pub use path_guard::{
    MAX_FILENAME_BYTES, MAX_REL_PATH_BYTES, ValidatedFileName, ValidatedRelPath,
    candidate_dir_name, sanitize_terminal_text,
};
pub use platform::{DurabilityLevel, RenameOutcome, StagedFileEvidence, file_evidence_from_handle};
pub use recovery::{
    IdentityMatchQuality, RecoveryFaultHooks, RecoveryOutcome, RecoveryReport,
    recover_post_finalization_crash, recover_post_finalization_crash_with_budgets,
    recover_post_finalization_crash_with_budgets_and_hooks,
    recover_post_finalization_crash_with_hooks, recover_staging_for_receiver,
    verify_recovery_evidence,
};
pub use recovery_scan::{
    recover_all_finalizing, recover_all_finalizing_with_budgets, recover_all_staging_for_receiver,
};
pub use resume_checkpoint::{
    ActiveResumeClaim, MAX_RESUME_RECORDS_PER_PEER, MAX_RESUME_RECORDS_PER_PROFILE,
    RESUME_STAGING_OVERHEAD_INODES, ResumeProofFile, RetainedResumeClaim,
    SingleFileResumeCheckpoint, claim_retained_single_file_resume, initialize_single_file_resume,
    load_single_file_resume_checkpoint, persist_single_file_resume_checkpoint,
    resume_staging_charge, verify_single_file_resume_checkpoint,
};
pub use resume_discard::{DiscardFailure, ResidualResumeStage, RetainedFolderResumeClaim};
pub use resume_ownership::{
    FOLDER_RESUME_RECORD_NAME, folder_resume_staging_key, retained_resume_receiver,
};
pub use resume_receive_capacity::reserve_receiver_resume_stage;
pub use resume_sender::{SenderFolderResumeRecord, SenderResumeRecord, SenderResumeStore};
pub use resume_stream::{
    CHECKPOINT_MAX_AGE, RESUME_RECEIVE_BUFFER_BYTES, stream_recv_resume_verified,
};
pub use source_dir_pin::{DirHandleCache, ScannedDirMeta, ScannedFolderPlan};
pub use source_pin::PinnedSourceFile;
#[doc(hidden)]
pub use staging_lock::CleanupFaultHooks;
pub use staging_lock::StagedCleanupHandle;

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("duplicate resume ID")]
    DuplicateResumeId,
    #[error("invalid file name: {0}")]
    InvalidFileName(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] dropsite_protocol::ProtocolError),
    #[error("resource budget exceeded: {0}")]
    BudgetExceeded(String),
    /// The resume-specific retention limit is reached. Unlike a general
    /// budget failure, a new transfer may continue without resume (D4).
    #[error("resume capacity exhausted: {0}")]
    ResumeCapacityExhausted(String),
    #[error("insufficient storage: required {required} + floor {floor} > available {available}")]
    InsufficientStorage {
        required: u64,
        floor: u64,
        available: u64,
    },
    #[error("source file mutated or replaced: {0}")]
    SourceMutated(String),
    #[error("unsupported source file type: {0}")]
    UnsupportedSourceType(String),
    #[error("unsupported platform operation: {0}")]
    UnsupportedPlatform(String),
    #[error("payload integrity mismatch: {0}")]
    IntegrityMismatch(String),
    #[error("resume data stream interrupted")]
    ResumeInterrupted,
    #[error("transfer cancelled")]
    Cancelled,
    #[error("pre-commit finalization failure: {0}")]
    PreCommitFailure(String),
    #[error("post-commit finalization failure: {0}")]
    PostCommitFailure(String),
    #[error("filesystem error: {0}")]
    Io(String),
}
