use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::cbor::encode_cde_bounded;
use crate::messages::ErrorCode;
use crate::{MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1, ProtocolError};

pub const BAO_CHUNK_GROUP_LOG: u8 = 4;
pub const MAX_TRANSFER_DATA_HEADER_BYTES: usize = 1024;
pub const MAX_TRANSFER_ERROR_DETAIL_BYTES: usize = 256;
pub const MAX_TRANSFER_FILENAME_BYTES: usize = 255;
pub const MIN_PREPARE_PROGRESS_STEP_BYTES: u64 = 16 * 1024;

/// 128-bit CSPRNG transfer identifier scoped to `(peer_device_id, h_id, transfer_id)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransferId(#[serde(with = "serde_bytes")] pub [u8; 16]);

impl TransferId {
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        for b in self.0 {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    pub fn short_hex(&self) -> String {
        let mut out = String::with_capacity(12);
        for b in &self.0[..6] {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    pub fn from_hex(s: &str) -> Result<Self, ProtocolError> {
        if s.len() != 32 {
            return Err(ProtocolError::Decode(
                "transfer_id hex must be 32 characters".into(),
            ));
        }
        let mut out = [0u8; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| ProtocolError::Decode("invalid transfer_id hex".into()))?;
        }
        Ok(Self(out))
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({})", self.short_hex())
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOffer {
    pub version: u16,
    pub transfer_id: TransferId,
    pub file_name: String,
    pub total_bytes: u64,
    pub chunk_group_log: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAccept {
    pub transfer_id: TransferId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferRejectReason {
    UserDeclined,
    NotTrusted,
    InvalidOffer,
    InsufficientStorage,
    ResourceLimit,
    UnsupportedCapability,
    TimedOut,
    DuplicateTransferId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReject {
    pub transfer_id: TransferId,
    pub reason: TransferRejectReason,
}

/// Optional liveness heartbeat sent during large-file Bao preparation (not proof of hashing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPrepareProgress {
    pub transfer_id: TransferId,
    pub hashed_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReady {
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes")]
    pub offer_commitment: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub bao_root: [u8; 32],
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStart {
    pub transfer_id: TransferId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferCancelReason {
    UserCancelled,
    SourceMutated,
    IntegrityFailed,
    StorageError,
    TimedOut,
    ResourceLimit,
    ProtocolError,
    TrustRevoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCancel {
    pub transfer_id: TransferId,
    pub reason: TransferCancelReason,
}

/// Wire-visible durability level achieved by the receiver upon finalization (`PROTOCOL.md` §5.2, `INV-FS-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompletionDurability {
    /// File payload flushed AND parent directory metadata synchronously flushed with full host
    /// barrier semantics (Linux `fsync(dir_fd)`, macOS `F_FULLFSYNC`).
    FullDirectoryAndFileSync,
    /// File payload AND parent directory metadata flushed via POSIX `fsync` when the host
    /// filesystem does not support stronger disk-cache barrier ioctls (e.g., macOS volumes where
    /// `F_FULLFSYNC` returns `ENOTSUP`/`EINVAL` and fallback `fsync` succeeds).
    DirectoryAndFileSyncedWithoutFullBarrier,
    /// Payload flushed pre-rename, atomic rename executed with `FILE_FLAG_WRITE_THROUGH`, and
    /// renamed file handle flushed post-rename (`FlushFileBuffers`), while unprivileged Win32/NTFS
    /// provides no user-mode guarantee that parent directory index buffers survive sudden power loss.
    FileFlushedDirectorySyncUnavailable,
}

impl CompletionDurability {
    /// Map a local durability classification to a wire-compatible value for the negotiated
    /// session protocol version (`PROTOCOL.md` §5.2):
    /// - `PROTOCOL_VERSION_V2`+: supports all variants including `DirectoryAndFileSyncedWithoutFullBarrier`.
    /// - `PROTOCOL_VERSION_V1` (M1.2 peers): conservatively maps `DirectoryAndFileSyncedWithoutFullBarrier`
    ///   to `FileFlushedDirectorySyncUnavailable` so legacy peers never receive an unknown enum variant
    ///   and barrier guarantees are never overstated.
    pub fn for_wire_protocol_version(self, negotiated_version: u16) -> Self {
        if negotiated_version >= crate::PROTOCOL_VERSION_V2 {
            self
        } else {
            match self {
                Self::FullDirectoryAndFileSync => Self::FullDirectoryAndFileSync,
                Self::DirectoryAndFileSyncedWithoutFullBarrier
                | Self::FileFlushedDirectorySyncUnavailable => {
                    Self::FileFlushedDirectorySyncUnavailable
                }
            }
        }
    }
}

/// Application-level durable completion confirmation (sent ONLY after durable finalization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferComplete {
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes")]
    pub offer_commitment: [u8; 32],
    pub final_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub bao_root: [u8; 32],
    pub durability: CompletionDurability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferErrorFrame {
    pub transfer_id: Option<TransferId>,
    pub code: ErrorCode,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferMessage {
    Offer(TransferOffer),
    Accept(TransferAccept),
    Reject(TransferReject),
    PrepareProgress(TransferPrepareProgress),
    Ready(TransferReady),
    Start(TransferStart),
    Cancel(TransferCancel),
    Complete(TransferComplete),
    Error(TransferErrorFrame),
    /// M1.4 extension. Appended to preserve v1 discriminants and historical frames.
    Resume(crate::file_resume_wire::FileResumeFrame),
}

impl TransferMessage {
    pub fn transfer_id(&self) -> Option<TransferId> {
        match self {
            Self::Offer(m) => Some(m.transfer_id),
            Self::Accept(m) => Some(m.transfer_id),
            Self::Reject(m) => Some(m.transfer_id),
            Self::PrepareProgress(m) => Some(m.transfer_id),
            Self::Ready(m) => Some(m.transfer_id),
            Self::Start(m) => Some(m.transfer_id),
            Self::Cancel(m) => Some(m.transfer_id),
            Self::Complete(m) => Some(m.transfer_id),
            Self::Error(m) => m.transfer_id,
            Self::Resume(frame) => match &frame.message {
                crate::file_resume_wire::FileResumeMessage::Retry { attempt, .. }
                | crate::file_resume_wire::FileResumeMessage::Missing { attempt, .. }
                | crate::file_resume_wire::FileResumeMessage::Start { attempt, .. } => {
                    Some(*attempt)
                }
                _ => None,
            },
        }
    }

    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Offer(offer) => offer.validate_bounds(),
            Self::Error(err) => {
                if err.detail.len() > MAX_TRANSFER_ERROR_DETAIL_BYTES {
                    return Err(ProtocolError::FrameTooLarge {
                        actual: err.detail.len(),
                        limit: MAX_TRANSFER_ERROR_DETAIL_BYTES,
                    });
                }
                Ok(())
            }
            Self::Resume(frame) => {
                frame.validate()?;
                let _ = frame.encode()?;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl TransferOffer {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION_V1 {
            return Err(ProtocolError::Violation(format!(
                "unsupported transfer offer version {}",
                self.version
            )));
        }
        if self.chunk_group_log != BAO_CHUNK_GROUP_LOG {
            return Err(ProtocolError::Violation(format!(
                "unsupported chunk_group_log {} (expected {BAO_CHUNK_GROUP_LOG})",
                self.chunk_group_log
            )));
        }
        if self.file_name.is_empty() || self.file_name.len() > MAX_TRANSFER_FILENAME_BYTES {
            return Err(ProtocolError::Violation(format!(
                "invalid transfer filename byte length {}",
                self.file_name.len()
            )));
        }
        Ok(())
    }
}

/// Bounded header at the start of `STREAM_KIND_TRANSFER_DATA` (`0x05`) before raw Bao bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferDataHeader {
    pub version: u16,
    pub transfer_id: TransferId,
}

impl TransferDataHeader {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION_V1 {
            return Err(ProtocolError::Violation(format!(
                "unsupported transfer data header version {}",
                self.version
            )));
        }
        Ok(())
    }
}

/// Deterministic commitment binding `TransferOffer` metadata to the authenticated session `H_id`.
/// Carried and verified in both `TransferReady` and `TransferComplete`.
pub fn transfer_offer_commitment(
    h_id: &[u8; 32],
    offer: &TransferOffer,
) -> Result<[u8; 32], ProtocolError> {
    offer.validate_bounds()?;
    let bytes = encode_cde_bounded(
        &(serde_bytes::Bytes::new(h_id), offer),
        MAX_CONTROL_FRAME_BYTES,
    )?;
    Ok(blake3::derive_key("dropsite-v1-transfer-offer", &bytes))
}

pub fn verify_offer_commitment(
    h_id: &[u8; 32],
    offer: &TransferOffer,
    received: &[u8; 32],
) -> Result<(), ProtocolError> {
    let expected = transfer_offer_commitment(h_id, offer)?;
    if !bool::from(expected.ct_eq(received)) {
        return Err(ProtocolError::CryptoFailed(
            "transfer offer_commitment mismatch".into(),
        ));
    }
    Ok(())
}
