use serde::{Deserialize, Serialize};

use crate::folder_resume::FolderResumeFrame;
use crate::messages::ErrorCode;
use crate::transfer::{
    BAO_CHUNK_GROUP_LOG, CompletionDurability, MAX_TRANSFER_ERROR_DETAIL_BYTES,
    MAX_TRANSFER_FILENAME_BYTES, TransferCancelReason, TransferId, TransferRejectReason,
};
use crate::{PROTOCOL_VERSION_V2, ProtocolError};

pub use crate::folder_manifest_wire::{
    FileStreamHeader, FolderDataHeader, FolderTreeRootHasher, MAX_FILE_STREAM_HEADER_BYTES,
    MAX_FOLDER_DATA_HEADER_BYTES, MAX_HEAVY_PHASE_DEADLINE_SECS, MAX_MANIFEST_CHUNK_BYTES,
    MAX_MANIFEST_DEADLINE_SECS, MAX_MANIFEST_RECORD_BYTES, MIN_PHASE_DEADLINE_SECS,
    ManifestDirRecord, ManifestFileRecord, ManifestHeader, audit_phase_deadline_secs,
    finalize_phase_deadline_secs, folder_offer_commitment, manifest_phase_deadline_secs,
    staging_phase_deadline_secs, verify_folder_offer_commitment,
};

/// Metadata-only folder transfer offer transmitted before user consent (`PROTOCOL.md` §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderOffer {
    pub version: u16,
    pub transfer_id: TransferId,
    pub root_name: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    pub manifest_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub manifest_hash: [u8; 32],
    pub chunk_group_log: u8,
}

impl FolderOffer {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION_V2 {
            return Err(ProtocolError::Violation(format!(
                "unsupported folder offer version {} (expected {PROTOCOL_VERSION_V2})",
                self.version
            )));
        }
        if self.chunk_group_log != BAO_CHUNK_GROUP_LOG {
            return Err(ProtocolError::Violation(format!(
                "unsupported chunk_group_log {} (expected {BAO_CHUNK_GROUP_LOG})",
                self.chunk_group_log
            )));
        }
        if self.root_name.is_empty() || self.root_name.len() > MAX_TRANSFER_FILENAME_BYTES {
            return Err(ProtocolError::Violation(format!(
                "invalid folder root_name byte length {}",
                self.root_name.len()
            )));
        }
        if self.manifest_bytes == 0 {
            return Err(ProtocolError::Violation(
                "folder offer manifest_bytes must be > 0".into(),
            ));
        }
        if self.file_count.checked_add(self.dir_count).is_none() {
            return Err(ProtocolError::Violation(
                "folder offer entry count overflow".into(),
            ));
        }
        Ok(())
    }

    pub fn total_entries(&self) -> Result<u64, ProtocolError> {
        self.file_count
            .checked_add(self.dir_count)
            .ok_or_else(|| ProtocolError::Violation("folder offer entry count overflow".into()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderAccept {
    pub transfer_id: TransferId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderReject {
    pub transfer_id: TransferId,
    pub reason: TransferRejectReason,
}

/// Non-empty sequential chunk of the canonical manifest byte stream (`1..=48 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderManifestChunk {
    pub transfer_id: TransferId,
    pub seq: u64,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub is_last: bool,
}

/// Receiver liveness heartbeat while creating staged subdirectories before `FolderStart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderStageProgress {
    pub transfer_id: TransferId,
    pub dirs_created: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderStart {
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes")]
    pub offer_commitment: [u8; 32],
}

/// Sender liveness heartbeat during lazy per-file Bao preparation (`Streaming` phase).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderPrepareProgress {
    pub transfer_id: TransferId,
    pub entry_index: u64,
    pub file_hashed_bytes: u64,
}

/// Sender liveness heartbeat during post-stream full source tree audit (separate from prep bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderAuditProgress {
    pub transfer_id: TransferId,
    pub entries_audited: u64,
}

/// Receiver liveness heartbeat during pre-rename bottom-up directory sync (`Finalizing` phase).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderFinalizeProgress {
    pub transfer_id: TransferId,
    pub dirs_synced: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderCancel {
    pub transfer_id: TransferId,
    pub reason: TransferCancelReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderComplete {
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes")]
    pub offer_commitment: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub manifest_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub tree_root: [u8; 32],
    pub final_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub durability: CompletionDurability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderErrorFrame {
    pub transfer_id: Option<TransferId>,
    pub code: ErrorCode,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderMessage {
    Offer(FolderOffer),
    Accept(FolderAccept),
    Reject(FolderReject),
    ManifestChunk(FolderManifestChunk),
    StageProgress(FolderStageProgress),
    Start(FolderStart),
    PrepareProgress(FolderPrepareProgress),
    AuditProgress(FolderAuditProgress),
    FinalizeProgress(FolderFinalizeProgress),
    Cancel(FolderCancel),
    Complete(FolderComplete),
    Error(FolderErrorFrame),
    Resume(FolderResumeFrame),
}

impl FolderMessage {
    pub fn transfer_id(&self) -> Option<TransferId> {
        match self {
            Self::Offer(m) => Some(m.transfer_id),
            Self::Accept(m) => Some(m.transfer_id),
            Self::Reject(m) => Some(m.transfer_id),
            Self::ManifestChunk(m) => Some(m.transfer_id),
            Self::StageProgress(m) => Some(m.transfer_id),
            Self::Start(m) => Some(m.transfer_id),
            Self::PrepareProgress(m) => Some(m.transfer_id),
            Self::AuditProgress(m) => Some(m.transfer_id),
            Self::FinalizeProgress(m) => Some(m.transfer_id),
            Self::Cancel(m) => Some(m.transfer_id),
            Self::Complete(m) => Some(m.transfer_id),
            Self::Error(m) => m.transfer_id,
            Self::Resume(m) => Some(m.transfer_id),
        }
    }

    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Resume(frame) => frame.validate_bounds(),
            Self::Offer(offer) => offer.validate_bounds(),
            Self::ManifestChunk(chunk) => {
                if chunk.data.is_empty() || chunk.data.len() > MAX_MANIFEST_CHUNK_BYTES {
                    return Err(ProtocolError::Violation(format!(
                        "FolderManifestChunk data length {} out of bounds (1..={MAX_MANIFEST_CHUNK_BYTES})",
                        chunk.data.len()
                    )));
                }
                Ok(())
            }
            Self::Error(err) => {
                if err.detail.len() > MAX_TRANSFER_ERROR_DETAIL_BYTES {
                    return Err(ProtocolError::FrameTooLarge {
                        actual: err.detail.len(),
                        limit: MAX_TRANSFER_ERROR_DETAIL_BYTES,
                    });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
