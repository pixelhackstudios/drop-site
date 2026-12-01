#![forbid(unsafe_code)]

//! DropSite versioned wire contracts, deterministic CBOR framing, and cryptographic transcript math.
//!
//! Pure data and codecs: zero I/O, zero async runtime, zero transport-library dependencies.

pub mod cbor;
mod cbor_preflight;
pub mod crypto;
pub mod file_resume;
pub mod file_resume_wire;
pub mod folder_fsm;
mod folder_manifest_wire;
pub mod folder_resume;
mod folder_sender_fsm;
pub mod folder_transfer;
pub mod messages;
pub mod transfer;
pub mod transfer_fsm;
mod transfer_sender_fsm;

use thiserror::Error;

pub use cbor::{
    decode_bounded, decode_canonical_bounded, decode_canonical_bounded_with_limits,
    encode_cde_bounded, validate_cbor_depth,
};
pub use crypto::{
    SasCode, derive_unbiased_sas_6digit, identity_transcript_hash, pair_commit_hash,
    pair_confirm_mac, pair_transcript_hash, sign_identity_proof, v2_session_transcript_hash,
    verify_identity_proof, verify_pair_commit, verify_pair_confirm_mac,
};
pub use file_resume_wire::EXT_CAP_FILE_RESUME_V1;
pub use folder_fsm::{FolderWirePhase, ReceiverFolderFsm, SenderFolderFsm};
pub use folder_transfer::{
    FileStreamHeader, FolderAccept, FolderAuditProgress, FolderCancel, FolderComplete,
    FolderDataHeader, FolderErrorFrame, FolderFinalizeProgress, FolderManifestChunk, FolderMessage,
    FolderOffer, FolderPrepareProgress, FolderReject, FolderStageProgress, FolderStart,
    FolderTreeRootHasher, MAX_FILE_STREAM_HEADER_BYTES, MAX_FOLDER_DATA_HEADER_BYTES,
    MAX_HEAVY_PHASE_DEADLINE_SECS, MAX_MANIFEST_CHUNK_BYTES, MAX_MANIFEST_DEADLINE_SECS,
    MAX_MANIFEST_RECORD_BYTES, MIN_PHASE_DEADLINE_SECS, ManifestDirRecord, ManifestFileRecord,
    ManifestHeader, audit_phase_deadline_secs, finalize_phase_deadline_secs,
    folder_offer_commitment, manifest_phase_deadline_secs, staging_phase_deadline_secs,
    verify_folder_offer_commitment,
};
pub use messages::{
    Capability, ControlMessage, EXT_CAP_FOLDER_TRANSFER_V1, ErrorCode, ExtCapabilitiesV2,
    HandshakeRole, IdentityHello, IdentityProof, MAX_EXT_CAP_LEN, MAX_EXT_CAPABILITIES,
    MAX_SUPPORTED_VERSIONS, PairChallenge, PairCommit, PairDecision, PairReveal,
    negotiate_protocol_version,
};
pub use transfer::{
    BAO_CHUNK_GROUP_LOG, CompletionDurability, MAX_TRANSFER_DATA_HEADER_BYTES,
    MAX_TRANSFER_ERROR_DETAIL_BYTES, MAX_TRANSFER_FILENAME_BYTES, MIN_PREPARE_PROGRESS_STEP_BYTES,
    TransferAccept, TransferCancel, TransferCancelReason, TransferComplete, TransferDataHeader,
    TransferErrorFrame, TransferId, TransferMessage, TransferOffer, TransferPrepareProgress,
    TransferReady, TransferReject, TransferRejectReason, TransferStart, transfer_offer_commitment,
    verify_offer_commitment,
};
pub use transfer_fsm::{ReceiverTransferFsm, SenderTransferFsm, TransferWirePhase};

/// ALPN identifier for DropSite v1/v2 connections.
pub const DROPSITE_ALPN: &[u8] = b"/dropsite/1";
pub const PROTOCOL_VERSION_V1: u16 = 1;
pub const PROTOCOL_VERSION_V2: u16 = 2;
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_CBOR_NESTING_DEPTH: usize = 8;
pub const MAX_CBOR_COLLECTION_ITEMS: usize = 1024;

/// Stream purpose tag sent as the first byte of each DropSite QUIC stream.
pub const STREAM_KIND_HANDSHAKE: u8 = 0x01;
pub const STREAM_KIND_PAIRING: u8 = 0x02;
pub const STREAM_KIND_CONTROL: u8 = 0x03;
pub const STREAM_KIND_TRANSFER_CONTROL: u8 = 0x04;
pub const STREAM_KIND_TRANSFER_DATA: u8 = 0x05;
pub const STREAM_KIND_FOLDER_CONTROL: u8 = 0x06;
pub const STREAM_KIND_FOLDER_DATA: u8 = 0x07;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame exceeds maximum allowed size ({actual} > {limit})")]
    FrameTooLarge { actual: usize, limit: usize },
    #[error("CBOR nesting depth exceeds limit ({limit})")]
    DepthLimitExceeded { limit: usize },
    #[error("CBOR serialization error: {0}")]
    Encode(String),
    #[error("CBOR deserialization error: {0}")]
    Decode(String),
    #[error("identity verification error: {0}")]
    Identity(#[from] dropsite_identity::IdentityError),
    #[error("protocol violation: {0}")]
    Violation(String),
    #[error("cryptographic verification failed: {0}")]
    CryptoFailed(String),
}
