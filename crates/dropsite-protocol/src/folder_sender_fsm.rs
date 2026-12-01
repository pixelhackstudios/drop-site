use subtle::ConstantTimeEq;

use crate::ProtocolError;
use crate::folder_fsm::FolderWirePhase;
use crate::folder_transfer::{
    FolderAccept, FolderCancel, FolderComplete, FolderErrorFrame, FolderFinalizeProgress,
    FolderOffer, FolderReject, FolderStageProgress, FolderStart, folder_offer_commitment,
};
use crate::transfer::{CompletionDurability, TransferCancelReason};
use crate::transfer_fsm::check_id;

/// Pure, transport-independent Sender folder transfer protocol FSM (`PROTOCOL.md` §6).
#[derive(Debug, Clone)]
pub struct SenderFolderFsm {
    offer: FolderOffer,
    offer_commitment: [u8; 32],
    phase: FolderWirePhase,
    last_dirs_created: u64,
    last_dirs_synced: u64,
    tree_root: Option<[u8; 32]>,
}

impl SenderFolderFsm {
    pub fn new(h_session: [u8; 32], offer: FolderOffer) -> Result<Self, ProtocolError> {
        let offer_commitment = folder_offer_commitment(&h_session, &offer)?;
        Ok(Self {
            offer,
            offer_commitment,
            phase: FolderWirePhase::AwaitingConsent,
            last_dirs_created: 0,
            last_dirs_synced: 0,
            tree_root: None,
        })
    }

    /// Activate the existing completion protocol after durable resume reconciliation.
    pub fn from_reconciled_offer(
        h_session: [u8; 32],
        mut offer: FolderOffer,
        attempt: crate::TransferId,
    ) -> Result<Self, ProtocolError> {
        offer.transfer_id = attempt;
        let mut fsm = Self::new(h_session, offer)?;
        fsm.phase = FolderWirePhase::Streaming;
        Ok(fsm)
    }

    pub fn phase(&self) -> FolderWirePhase {
        self.phase
    }

    pub fn offer_commitment(&self) -> [u8; 32] {
        self.offer_commitment
    }

    pub fn on_accept(&mut self, msg: &FolderAccept) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingConsent, "FolderAccept")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        self.phase = FolderWirePhase::SendingManifest;
        Ok(())
    }

    pub fn on_reject(&mut self, msg: &FolderReject) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingConsent, "FolderReject")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        self.phase = FolderWirePhase::Rejected;
        Ok(())
    }

    pub fn on_manifest_sent(&mut self) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::SendingManifest, "manifest sent")?;
        self.phase = FolderWirePhase::AwaitingStart;
        Ok(())
    }

    pub fn on_stage_progress(&mut self, msg: &FolderStageProgress) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingStart, "FolderStageProgress")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        if msg.dirs_created <= self.last_dirs_created || msg.dirs_created > self.offer.dir_count {
            return Err(ProtocolError::Violation(
                "FolderStageProgress dirs_created must strictly increase within dir_count".into(),
            ));
        }
        self.last_dirs_created = msg.dirs_created;
        Ok(())
    }

    pub fn on_start(&mut self, msg: &FolderStart) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::AwaitingStart, "FolderStart")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        if !bool::from(msg.offer_commitment.ct_eq(&self.offer_commitment)) {
            return Err(ProtocolError::CryptoFailed(
                "FolderStart offer_commitment mismatch".into(),
            ));
        }
        self.phase = FolderWirePhase::Streaming;
        Ok(())
    }

    pub fn on_stream_finished(&mut self, tree_root: [u8; 32]) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::Streaming, "stream finished")?;
        self.tree_root = Some(tree_root);
        self.phase = FolderWirePhase::Finalizing;
        Ok(())
    }

    pub fn on_finalize_progress(
        &mut self,
        msg: &FolderFinalizeProgress,
    ) -> Result<(), ProtocolError> {
        self.expect_phase(FolderWirePhase::Finalizing, "FolderFinalizeProgress")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        let max_dirs = self.offer.dir_count.saturating_add(1);
        if msg.dirs_synced <= self.last_dirs_synced || msg.dirs_synced > max_dirs {
            return Err(ProtocolError::Violation(
                "FolderFinalizeProgress dirs_synced must strictly increase within dir_count + 1"
                    .into(),
            ));
        }
        self.last_dirs_synced = msg.dirs_synced;
        Ok(())
    }

    pub fn on_complete(
        &mut self,
        msg: &FolderComplete,
    ) -> Result<CompletionDurability, ProtocolError> {
        self.expect_phase(FolderWirePhase::Finalizing, "FolderComplete")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        if msg.final_bytes != self.offer.total_bytes
            || msg.file_count != self.offer.file_count
            || msg.dir_count != self.offer.dir_count
        {
            return Err(ProtocolError::Violation(
                "FolderComplete totals do not match FolderOffer".into(),
            ));
        }
        if !bool::from(msg.offer_commitment.ct_eq(&self.offer_commitment)) {
            return Err(ProtocolError::CryptoFailed(
                "FolderComplete offer_commitment mismatch".into(),
            ));
        }
        if !bool::from(msg.manifest_hash.ct_eq(&self.offer.manifest_hash)) {
            return Err(ProtocolError::CryptoFailed(
                "FolderComplete manifest_hash mismatch".into(),
            ));
        }
        let expected_tree = self
            .tree_root
            .ok_or_else(|| ProtocolError::Violation("missing committed tree_root".into()))?;
        if !bool::from(msg.tree_root.ct_eq(&expected_tree)) {
            return Err(ProtocolError::CryptoFailed(
                "FolderComplete tree_root mismatch".into(),
            ));
        }
        self.phase = FolderWirePhase::Completed;
        Ok(msg.durability)
    }

    pub fn on_remote_cancel(&mut self, msg: &FolderCancel) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received FolderCancel in terminal state".into(),
            ));
        }
        check_id(self.offer.transfer_id, msg.transfer_id)?;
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
        self.phase = FolderWirePhase::Cancelled;
        Ok(FolderCancel {
            transfer_id: self.offer.transfer_id,
            reason,
        })
    }

    pub fn on_remote_error(&mut self, msg: &FolderErrorFrame) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received FolderError in terminal state".into(),
            ));
        }
        if let Some(id) = msg.transfer_id {
            check_id(self.offer.transfer_id, id)?;
        }
        self.phase = FolderWirePhase::Failed;
        Ok(())
    }

    fn expect_phase(&self, expected: FolderWirePhase, action: &str) -> Result<(), ProtocolError> {
        if self.phase != expected {
            return Err(ProtocolError::Violation(format!(
                "invalid sender folder transition for {action}: in {:?}, expected {expected:?}",
                self.phase
            )));
        }
        Ok(())
    }
}
