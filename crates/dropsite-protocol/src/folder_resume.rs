//! Content commitment and bounded catalog frames for resumable folders.

use dropsite_identity::DeviceId;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::file_resume::{MAX_FILE_RESUME_RANGES, MissingFileRange, validate_file_resume_ranges};
use crate::file_resume_wire::MAX_RESUME_INTENT_TICKET_BYTES;
use crate::{FolderOffer, MAX_CONTROL_FRAME_BYTES, ProtocolError, TransferId, encode_cde_bounded};

pub const EXT_CAP_FOLDER_RESUME_V1: &str = "dropsite.folder-resume.v1";
pub const FOLDER_RESUME_VERSION: u16 = 1;
pub const MAX_FOLDER_CATALOG_CHUNK_BYTES: usize = 48 * 1024;
pub const FOLDER_RESUME_ROOT_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FolderResumeId(#[serde(with = "serde_bytes")] pub [u8; 16]);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderResumeFrame {
    pub version: u16,
    pub transfer_id: TransferId,
    pub message: FolderResumeMessage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderResumeMessage {
    /// Sent after consent and after the sender has persisted this commitment.
    Prepare(FolderResumeCommitment),
    /// The receiver has reserved capacity and is ready to read the catalog.
    CatalogReady {
        id: FolderResumeId,
    },
    Catalog(FolderResumeCatalogChunk),
    /// Sent after the receiver's commitment is durable, or on reconciliation.
    Committed {
        id: FolderResumeId,
        #[serde(with = "serde_bytes")]
        binding: [u8; 32],
    },
    /// Fall back to the ordinary path while no resumable payload has been sent.
    Decline,
    /// The original sender asks to reconcile a durable commitment on a new session.
    Reconcile {
        id: FolderResumeId,
        #[serde(with = "serde_bytes")]
        binding: [u8; 32],
    },
    Repair(FolderResumeFileRepair),
    RepairsDone {
        id: FolderResumeId,
    },
    Intent {
        id: FolderResumeId,
        ticket: String,
    },
    IntentAccepted {
        id: FolderResumeId,
    },
}

impl FolderResumeFrame {
    pub fn new(transfer_id: TransferId, message: FolderResumeMessage) -> Self {
        Self {
            version: FOLDER_RESUME_VERSION,
            transfer_id,
            message,
        }
    }

    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.version != FOLDER_RESUME_VERSION {
            return Err(ProtocolError::Violation(
                "unsupported folder resume version".into(),
            ));
        }
        match &self.message {
            FolderResumeMessage::Prepare(commitment) => {
                if commitment.offer.transfer_id != self.transfer_id {
                    return Err(ProtocolError::Violation(
                        "folder resume preparation attempt differs from offer".into(),
                    ));
                }
                commitment.validate_bounds()
            }
            FolderResumeMessage::Catalog(chunk) => chunk.validate_bounds(),
            FolderResumeMessage::Repair(repair) => {
                if repair.ranges.len() > MAX_FILE_RESUME_RANGES {
                    return Err(ProtocolError::Violation(
                        "folder repair exceeds range bound".into(),
                    ));
                }
                Ok(())
            }
            FolderResumeMessage::Intent { ticket, .. }
                if ticket.is_empty() || ticket.len() > MAX_RESUME_INTENT_TICKET_BYTES =>
            {
                Err(ProtocolError::Violation(
                    "invalid folder retry intent ticket".into(),
                ))
            }
            FolderResumeMessage::CatalogReady { .. }
            | FolderResumeMessage::Committed { .. }
            | FolderResumeMessage::Reconcile { .. }
            | FolderResumeMessage::RepairsDone { .. }
            | FolderResumeMessage::Intent { .. }
            | FolderResumeMessage::IntentAccepted { .. }
            | FolderResumeMessage::Decline => Ok(()),
        }
    }

    /// Require every frame on an established retry stream to name its attempt.
    pub fn validate_attempt(&self, attempt: TransferId) -> Result<(), ProtocolError> {
        self.validate_bounds()?;
        if self.transfer_id != attempt {
            return Err(ProtocolError::Violation(
                "folder resume attempt mismatch".into(),
            ));
        }
        Ok(())
    }

    pub fn verify_reconcile(
        &self,
        commitment: &FolderResumeCommitment,
        session: &[u8; 32],
    ) -> Result<(), ProtocolError> {
        self.validate_bounds()?;
        let expected = commitment.attempt_binding(session, self.transfer_id)?;
        if let FolderResumeMessage::Reconcile { id, binding } = &self.message
            && self.transfer_id != commitment.offer.transfer_id
            && *id == commitment.id
            && bool::from(binding.ct_eq(&expected))
        {
            return Ok(());
        }
        Err(ProtocolError::CryptoFailed(
            "folder resume reconciliation differs from the retained commitment".into(),
        ))
    }

    pub fn verify_committed(
        &self,
        commitment: &FolderResumeCommitment,
        session: &[u8; 32],
        attempt: TransferId,
    ) -> Result<(), ProtocolError> {
        self.validate_bounds()?;
        let expected = commitment.attempt_binding(session, attempt)?;
        if let FolderResumeMessage::Committed { id, binding } = &self.message
            && self.transfer_id == attempt
            && *id == commitment.id
            && bool::from(binding.ct_eq(&expected))
        {
            return Ok(());
        }
        Err(ProtocolError::CryptoFailed(
            "folder resume acknowledgment differs from the active commitment".into(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderResumeFileRepair {
    pub id: FolderResumeId,
    pub index: u64,
    pub ranges: Vec<MissingFileRange>,
}

impl FolderResumeFileRepair {
    /// This check uses the immutable local commitment and the manifest's file size.
    pub fn validate_for(
        &self,
        expected_id: FolderResumeId,
        expected_index: u64,
        total: u64,
    ) -> Result<(), ProtocolError> {
        if self.id != expected_id || self.index != expected_index {
            return Err(ProtocolError::Violation(
                "folder repair differs from the active file".into(),
            ));
        }
        if total != 0 && self.ranges.is_empty() {
            return Err(ProtocolError::Violation(
                "nonempty folder file requires repair ranges".into(),
            ));
        }
        validate_file_resume_ranges(total, &self.ranges)
    }
}

/// The offer retains its original ID as part of the accepted metadata. A
/// retry has a separate attempt ID and cannot change the accepted offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderResumeCommitment {
    pub id: FolderResumeId,
    pub sender: DeviceId,
    pub receiver: DeviceId,
    pub offer: FolderOffer,
    #[serde(with = "serde_bytes")]
    pub tree_root: [u8; 32],
}

impl FolderResumeCommitment {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.sender == self.receiver {
            return Err(ProtocolError::Violation(
                "invalid folder resume participants".into(),
            ));
        }
        self.offer.validate_bounds()
    }

    pub fn validate_initial_for(
        &self,
        offer: &FolderOffer,
        sender: DeviceId,
        receiver: DeviceId,
    ) -> Result<(), ProtocolError> {
        self.validate_bounds()?;
        if &self.offer != offer || self.sender != sender || self.receiver != receiver {
            return Err(ProtocolError::Violation(
                "folder resume commitment differs from the accepted offer or participant roles"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn reconcile_frame(
        &self,
        session: &[u8; 32],
        attempt: TransferId,
    ) -> Result<FolderResumeFrame, ProtocolError> {
        let frame = FolderResumeFrame::new(
            attempt,
            FolderResumeMessage::Reconcile {
                id: self.id,
                binding: self.attempt_binding(session, attempt)?,
            },
        );
        frame.verify_reconcile(self, session)?;
        Ok(frame)
    }

    pub fn committed_frame(
        &self,
        session: &[u8; 32],
        attempt: TransferId,
    ) -> Result<FolderResumeFrame, ProtocolError> {
        Ok(FolderResumeFrame::new(
            attempt,
            FolderResumeMessage::Committed {
                id: self.id,
                binding: self.attempt_binding(session, attempt)?,
            },
        ))
    }

    /// Both initial commitment acknowledgement and retry include the
    /// authenticated session and wire-attempt ID.
    pub fn attempt_binding(
        &self,
        session: &[u8; 32],
        attempt: TransferId,
    ) -> Result<[u8; 32], ProtocolError> {
        self.validate_bounds()?;
        let encoded = encode_cde_bounded(&(session, attempt, self), MAX_CONTROL_FRAME_BYTES)?;
        Ok(blake3::derive_key(
            "dropsite-v1-folder-resume-attempt",
            &encoded,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderResumeCatalogChunk {
    pub id: FolderResumeId,
    pub first_index: u64,
    #[serde(with = "serde_bytes")]
    pub roots: Vec<u8>,
}

impl FolderResumeCatalogChunk {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.roots.is_empty()
            || self.roots.len() > MAX_FOLDER_CATALOG_CHUNK_BYTES
            || !self.roots.len().is_multiple_of(FOLDER_RESUME_ROOT_BYTES)
            || self
                .first_index
                .checked_add((self.roots.len() / FOLDER_RESUME_ROOT_BYTES) as u64)
                .is_none()
        {
            return Err(ProtocolError::Violation(
                "invalid folder resume catalog frame".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_frame_rejects_replayed_attempt_and_invalid_commitment_or_ranges() {
        let attempt = TransferId([1; 16]);
        let id = FolderResumeId([2; 16]);
        let repair = FolderResumeFileRepair {
            id,
            index: 0,
            ranges: vec![MissingFileRange {
                start: 0,
                end: 1024,
            }],
        };
        let frame = FolderResumeFrame::new(attempt, FolderResumeMessage::Repair(repair.clone()));
        assert!(frame.validate_attempt(attempt).is_ok());
        assert!(frame.validate_attempt(TransferId([3; 16])).is_err());
        assert!(repair.validate_for(id, 0, 1024).is_ok());
        assert!(
            repair
                .validate_for(FolderResumeId([4; 16]), 0, 1024)
                .is_err()
        );
        assert!(repair.validate_for(id, 1, 1024).is_err());
        let mut changed = repair;
        changed.ranges[0].end = 1025;
        assert!(changed.validate_for(id, 0, 1024).is_err());
    }

    #[test]
    fn catalog_chunk_geometry_and_frame_bound() {
        let mut chunk = FolderResumeCatalogChunk {
            id: FolderResumeId([1; 16]),
            first_index: 0,
            roots: vec![0; MAX_FOLDER_CATALOG_CHUNK_BYTES],
        };
        assert!(chunk.validate_bounds().is_ok());
        assert!(encode_cde_bounded(&chunk, MAX_CONTROL_FRAME_BYTES).is_ok());
        chunk.first_index = u64::MAX;
        assert!(chunk.validate_bounds().is_err());
        chunk.first_index = 0;
        chunk.roots.push(0);
        assert!(chunk.validate_bounds().is_err());
        chunk.roots.truncate(31);
        assert!(chunk.validate_bounds().is_err());
        chunk.roots.clear();
        assert!(chunk.validate_bounds().is_err());
    }

    #[test]
    fn binding_changes_with_session_attempt_roles_and_committed_content() {
        let mut accepted = FolderResumeCommitment {
            id: FolderResumeId([3; 16]),
            sender: DeviceId::from_ed25519_bytes([5; 32]),
            receiver: DeviceId::from_ed25519_bytes([6; 32]),
            offer: FolderOffer {
                version: crate::PROTOCOL_VERSION_V2,
                transfer_id: TransferId([4; 16]),
                root_name: "project".into(),
                total_bytes: 1024,
                file_count: 1,
                dir_count: 0,
                manifest_bytes: 100,
                manifest_hash: [7; 32],
                chunk_group_log: crate::BAO_CHUNK_GROUP_LOG,
            },
            tree_root: [8; 32],
        };
        let session = [1; 32];
        let attempt = TransferId([2; 16]);
        let original = accepted.attempt_binding(&session, attempt).unwrap();
        let initial = accepted.offer.transfer_id;
        assert!(
            accepted
                .validate_initial_for(&accepted.offer, accepted.sender, accepted.receiver)
                .is_ok()
        );
        assert!(
            accepted
                .validate_initial_for(&accepted.offer, accepted.receiver, accepted.sender)
                .is_err()
        );
        let ack = accepted.committed_frame(&session, initial).unwrap();
        assert!(ack.verify_committed(&accepted, &session, initial).is_ok());
        assert!(ack.verify_committed(&accepted, &[2; 32], initial).is_err());
        assert!(ack.verify_committed(&accepted, &session, attempt).is_err());
        let reconcile = accepted.reconcile_frame(&session, attempt).unwrap();
        assert!(reconcile.verify_reconcile(&accepted, &session).is_ok());
        assert!(reconcile.verify_reconcile(&accepted, &[2; 32]).is_err());
        let mut replay = reconcile;
        replay.transfer_id = TransferId([3; 16]);
        assert!(replay.verify_reconcile(&accepted, &session).is_err());
        assert!(accepted.reconcile_frame(&session, initial).is_err());
        assert_ne!(
            accepted.attempt_binding(&[2; 32], attempt).unwrap(),
            original
        );
        assert_ne!(
            accepted
                .attempt_binding(&session, TransferId([3; 16]))
                .unwrap(),
            original
        );
        std::mem::swap(&mut accepted.sender, &mut accepted.receiver);
        assert_ne!(
            accepted.attempt_binding(&session, attempt).unwrap(),
            original
        );
        std::mem::swap(&mut accepted.sender, &mut accepted.receiver);
        accepted.offer.manifest_hash[0] ^= 1;
        assert_ne!(
            accepted.attempt_binding(&session, attempt).unwrap(),
            original
        );
        accepted.offer.manifest_hash[0] ^= 1;
        accepted.tree_root[0] ^= 1;
        assert_ne!(
            accepted.attempt_binding(&session, attempt).unwrap(),
            original
        );
    }
}
