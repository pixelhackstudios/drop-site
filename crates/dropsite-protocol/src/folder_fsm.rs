use crate::ProtocolError;
use crate::folder_transfer::{
    FolderAccept, FolderAuditProgress, FolderCancel, FolderComplete, FolderErrorFrame,
    FolderFinalizeProgress, FolderManifestChunk, FolderOffer, FolderPrepareProgress, FolderReject,
    FolderStageProgress, FolderStart, MAX_MANIFEST_CHUNK_BYTES, folder_offer_commitment,
};
use crate::transfer::{
    CompletionDurability, MIN_PREPARE_PROGRESS_STEP_BYTES, TransferCancelReason,
    TransferRejectReason,
};
use crate::transfer_fsm::check_id;

pub use crate::folder_sender_fsm::SenderFolderFsm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderWirePhase {
    AwaitingOffer,
    AwaitingConsent,
    AwaitingManifest,
    SendingManifest,
    StagingDirs,
    AwaitingStart,
    Streaming,
    Finalizing,
    Completed,
    Rejected,
    Cancelled,
    Failed,
}

impl FolderWirePhase {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Rejected | Self::Cancelled | Self::Failed
        )
    }
}

/// Pure, transport-independent Receiver folder transfer protocol FSM (`PROTOCOL.md` §6).
#[derive(Debug, Clone)]
pub struct ReceiverFolderFsm {
    h_session: [u8; 32],
    phase: FolderWirePhase,
    offer: Option<FolderOffer>,
    offer_commitment: Option<[u8; 32]>,
    expected_manifest_seq: u64,
    received_manifest_bytes: u64,
    last_dirs_created: u64,
    last_prep: Option<(u64, u64)>,
    last_entries_audited: u64,
    last_dirs_synced: u64,
    tree_root: Option<[u8; 32]>,
}

impl ReceiverFolderFsm {
    pub fn new(h_session: [u8; 32]) -> Self {
        Self {
            h_session,
            phase: FolderWirePhase::AwaitingOffer,
            offer: None,
            offer_commitment: None,
            expected_manifest_seq: 0,
            received_manifest_bytes: 0,
            last_dirs_created: 0,
            last_prep: None,
            last_entries_audited: 0,
            last_dirs_synced: 0,
            tree_root: None,
        }
    }

    /// Activate the existing completion protocol after durable resume reconciliation.
    pub fn from_reconciled_offer(
        h_session: [u8; 32],
        mut offer: FolderOffer,
        attempt: crate::TransferId,
    ) -> Result<Self, ProtocolError> {
        offer.transfer_id = attempt;
        let mut fsm = Self::new(h_session);
        fsm.on_offer(offer)?;
        fsm.phase = FolderWirePhase::Streaming;
        Ok(fsm)
    }

    pub fn phase(&self) -> FolderWirePhase {
        self.phase
    }
    pub fn offer_commitment(&self) -> Option<[u8; 32]> {
        self.offer_commitment
    }

    pub fn on_offer(&mut self, offer: FolderOffer) -> Result<[u8; 32], ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingOffer, "FolderOffer")?;
        let commitment = folder_offer_commitment(&self.h_session, &offer)?;
        self.offer = Some(offer);
        self.offer_commitment = Some(commitment);
        self.phase = FolderWirePhase::AwaitingConsent;
        Ok(commitment)
    }

    pub fn on_local_accept(&mut self) -> Result<FolderAccept, ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingConsent, "local accept")?;
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = FolderWirePhase::AwaitingManifest;
        Ok(FolderAccept { transfer_id })
    }

    pub fn on_local_reject(
        &mut self,
        reason: TransferRejectReason,
    ) -> Result<FolderReject, ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingConsent, "local reject")?;
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = FolderWirePhase::Rejected;
        Ok(FolderReject {
            transfer_id,
            reason,
        })
    }

    /// Validate a sequential, non-empty manifest chunk. Returns `true` when the terminal chunk arrives.
    pub fn on_manifest_chunk(
        &mut self,
        chunk: &FolderManifestChunk,
    ) -> Result<bool, ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingManifest, "FolderManifestChunk")?;
        let offer = self.require_offer()?;
        check_id(offer.transfer_id, chunk.transfer_id)?;
        if chunk.seq != self.expected_manifest_seq {
            return Err(ProtocolError::Violation(format!(
                "manifest chunk seq mismatch (expected {}, got {})",
                self.expected_manifest_seq, chunk.seq
            )));
        }
        if chunk.data.is_empty() || chunk.data.len() > MAX_MANIFEST_CHUNK_BYTES {
            return Err(ProtocolError::Violation(format!(
                "FolderManifestChunk length {} out of bounds (1..={MAX_MANIFEST_CHUNK_BYTES})",
                chunk.data.len()
            )));
        }
        let next_total = self
            .received_manifest_bytes
            .checked_add(chunk.data.len() as u64)
            .ok_or_else(|| ProtocolError::Violation("manifest byte count overflow".into()))?;
        if next_total > offer.manifest_bytes {
            return Err(ProtocolError::Violation(
                "manifest chunks exceed declared manifest_bytes".into(),
            ));
        }
        if chunk.is_last != (next_total == offer.manifest_bytes) {
            return Err(ProtocolError::Violation(
                "manifest terminal flag inconsistent with declared manifest_bytes".into(),
            ));
        }
        self.expected_manifest_seq += 1;
        self.received_manifest_bytes = next_total;
        if chunk.is_last {
            self.phase = FolderWirePhase::StagingDirs;
        }
        Ok(chunk.is_last)
    }

    pub fn on_local_stage_progress(
        &mut self,
        dirs_created: u64,
    ) -> Result<FolderStageProgress, ProtocolError> {
        self.expect_phase(FolderWirePhase::StagingDirs, "local stage progress")?;
        let (transfer_id, dir_count) = {
            let offer = self.require_offer()?;
            (offer.transfer_id, offer.dir_count)
        };
        if dirs_created <= self.last_dirs_created || dirs_created > dir_count {
            return Err(ProtocolError::Violation(
                "invalid FolderStageProgress dirs_created".into(),
            ));
        }
        self.last_dirs_created = dirs_created;
        Ok(FolderStageProgress {
            transfer_id,
            dirs_created,
        })
    }

    pub fn on_local_start(&mut self) -> Result<FolderStart, ProtocolError> {
        self.expect_phase(FolderWirePhase::StagingDirs, "local start")?;
        let transfer_id = self.require_offer()?.transfer_id;
        let offer_commitment = self
            .offer_commitment
            .ok_or_else(|| ProtocolError::Violation("missing offer_commitment at start".into()))?;
        self.phase = FolderWirePhase::Streaming;
        Ok(FolderStart {
            transfer_id,
            offer_commitment,
        })
    }

    /// Validate sender lazy per-file preparation liveness against declared `file_size`.
    pub fn on_prepare_progress(
        &mut self,
        msg: &FolderPrepareProgress,
        file_size: u64,
    ) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::Streaming, "FolderPrepareProgress")?;
        let offer = self.require_offer()?;
        check_id(offer.transfer_id, msg.transfer_id)?;
        if self.last_entries_audited > 0 {
            return Err(ProtocolError::Violation(
                "PrepareProgress forbidden after AuditProgress".into(),
            ));
        }
        if msg.entry_index >= offer.file_count || msg.file_hashed_bytes > file_size {
            return Err(ProtocolError::Violation(
                "FolderPrepareProgress out of bounds".into(),
            ));
        }
        let step_ok = match self.last_prep {
            Some((prev_idx, _)) if msg.entry_index < prev_idx => {
                return Err(ProtocolError::Violation(
                    "PrepareProgress entry_index moved backwards".into(),
                ));
            }
            Some((prev_idx, prev_bytes)) if msg.entry_index == prev_idx => {
                if msg.file_hashed_bytes <= prev_bytes {
                    return Err(ProtocolError::Violation(
                        "PrepareProgress must strictly increase".into(),
                    ));
                }
                let delta = msg.file_hashed_bytes - prev_bytes;
                delta >= MIN_PREPARE_PROGRESS_STEP_BYTES || msg.file_hashed_bytes == file_size
            }
            _ => {
                msg.file_hashed_bytes >= MIN_PREPARE_PROGRESS_STEP_BYTES
                    || msg.file_hashed_bytes == file_size
            }
        };
        if !step_ok {
            return Err(ProtocolError::Violation(
                "PrepareProgress step below 16 KiB minimum".into(),
            ));
        }
        self.last_prep = Some((msg.entry_index, msg.file_hashed_bytes));
        Ok(())
    }

    /// Validate sender post-stream source audit liveness (separate work unit from prep bytes).
    pub fn on_audit_progress(&mut self, msg: &FolderAuditProgress) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::Streaming, "FolderAuditProgress")?;
        let offer = self.require_offer()?;
        check_id(offer.transfer_id, msg.transfer_id)?;
        let max_entries = offer.total_entries()?;
        if msg.entries_audited <= self.last_entries_audited || msg.entries_audited > max_entries {
            return Err(ProtocolError::Violation(
                "FolderAuditProgress entries_audited must strictly increase within total entries"
                    .into(),
            ));
        }
        self.last_entries_audited = msg.entries_audited;
        Ok(())
    }

    pub fn on_tree_verified(&mut self, tree_root: [u8; 32]) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::Streaming, "tree verified")?;
        self.tree_root = Some(tree_root);
        self.phase = FolderWirePhase::Finalizing;
        Ok(())
    }

    pub fn on_local_finalize_progress(
        &mut self,
        dirs_synced: u64,
    ) -> Result<FolderFinalizeProgress, ProtocolError> {
        self.expect_phase(FolderWirePhase::Finalizing, "local finalize progress")?;
        let (transfer_id, max_dirs) = {
            let offer = self.require_offer()?;
            (offer.transfer_id, offer.dir_count.saturating_add(1))
        };
        if dirs_synced <= self.last_dirs_synced || dirs_synced > max_dirs {
            return Err(ProtocolError::Violation(
                "invalid FolderFinalizeProgress dirs_synced".into(),
            ));
        }
        self.last_dirs_synced = dirs_synced;
        Ok(FolderFinalizeProgress {
            transfer_id,
            dirs_synced,
        })
    }

    pub fn on_durably_finalized(
        &mut self,
        durability: CompletionDurability,
    ) -> Result<FolderComplete, ProtocolError> {
        self.expect_phase(FolderWirePhase::Finalizing, "durable finalization")?;
        let offer = self.require_offer()?.clone();
        let offer_commitment = self.offer_commitment.ok_or_else(|| {
            ProtocolError::Violation("missing offer_commitment at completion".into())
        })?;
        let tree_root = self
            .tree_root
            .ok_or_else(|| ProtocolError::Violation("missing tree_root at completion".into()))?;
        self.phase = FolderWirePhase::Completed;
        Ok(FolderComplete {
            transfer_id: offer.transfer_id,
            offer_commitment,
            manifest_hash: offer.manifest_hash,
            tree_root,
            final_bytes: offer.total_bytes,
            file_count: offer.file_count,
            dir_count: offer.dir_count,
            durability,
        })
    }

    pub fn on_remote_cancel(&mut self, msg: &FolderCancel) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received FolderCancel in terminal state".into(),
            ));
        }
        check_id(self.require_offer()?.transfer_id, msg.transfer_id)?;
        self.phase = FolderWirePhase::Cancelled;
        Ok(())
    }

    pub fn on_local_cancel(
        &mut self,
        reason: TransferCancelReason,
    ) -> Result<FolderCancel, ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "cannot cancel folder transfer in terminal state".into(),
            ));
        }
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = FolderWirePhase::Cancelled;
        Ok(FolderCancel {
            transfer_id,
            reason,
        })
    }

    pub fn on_remote_error(&mut self, msg: &FolderErrorFrame) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received FolderError in terminal state".into(),
            ));
        }
        if let (Some(offer), Some(id)) = (&self.offer, msg.transfer_id) {
            check_id(offer.transfer_id, id)?;
        }
        self.phase = FolderWirePhase::Failed;
        Ok(())
    }

    fn require_offer(&self) -> Result<&FolderOffer, ProtocolError> {
        self.offer
            .as_ref()
            .ok_or_else(|| ProtocolError::Violation("no FolderOffer recorded".into()))
    }

    fn expect_phase(&self, expected: FolderWirePhase, action: &str) -> Result<(), ProtocolError> {
        if self.phase != expected {
            return Err(ProtocolError::Violation(format!(
                "invalid folder state transition for {action}: in {:?}, expected {expected:?}",
                self.phase
            )));
        }
        Ok(())
    }
}
