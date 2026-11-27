#![forbid(unsafe_code)]

//! DropSite versioned wire contracts, deterministic CBOR framing, and cryptographic transcript math.
//!
//! Pure data and codecs: zero I/O, zero async runtime, zero transport-library dependencies.

pub mod cbor;
pub mod crypto;
pub mod messages;
pub mod transfer;
pub mod transfer_fsm;
mod transfer_sender_fsm;

use thiserror::Error;

pub use cbor::{decode_bounded, encode_cde_bounded, validate_cbor_depth};
pub use crypto::{
    SasCode, derive_unbiased_sas_6digit, identity_transcript_hash, pair_commit_hash,
    pair_confirm_mac, pair_transcript_hash, sign_identity_proof, verify_identity_proof,
    verify_pair_commit, verify_pair_confirm_mac,
};
pub use messages::{
    Capability, ControlMessage, ErrorCode, HandshakeRole, IdentityHello, IdentityProof,
    PairChallenge, PairCommit, PairDecision, PairReveal,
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

/// ALPN identifier for DropSite v1 connections.
pub const DROPSITE_ALPN: &[u8] = b"/dropsite/1";
pub const PROTOCOL_VERSION_V1: u16 = 1;
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_CBOR_NESTING_DEPTH: usize = 8;

/// Stream purpose tag sent as the first byte of each DropSite QUIC stream.
pub const STREAM_KIND_HANDSHAKE: u8 = 0x01;
pub const STREAM_KIND_PAIRING: u8 = 0x02;
pub const STREAM_KIND_CONTROL: u8 = 0x03;
pub const STREAM_KIND_TRANSFER_CONTROL: u8 = 0x04;
pub const STREAM_KIND_TRANSFER_DATA: u8 = 0x05;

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
