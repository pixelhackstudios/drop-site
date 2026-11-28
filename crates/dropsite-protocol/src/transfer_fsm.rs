use crate::ProtocolError;
use crate::transfer::{
    CompletionDurability, MIN_PREPARE_PROGRESS_STEP_BYTES, TransferAccept, TransferCancel,
    TransferCancelReason, TransferComplete, TransferErrorFrame, TransferId, TransferOffer,
    TransferPrepareProgress, TransferReady, TransferReject, TransferRejectReason, TransferStart,
    transfer_offer_commitment, verify_offer_commitment,
};

pub use crate::transfer_sender_fsm::SenderTransferFsm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferWirePhase {
    AwaitingOffer,
    AwaitingConsent,
    AwaitingReady,
    AwaitingStart,
    Streaming,
    Finalizing,
    Completed,
    Rejected,
    Cancelled,
    Failed,
}

impl TransferWirePhase {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Rejected | Self::Cancelled | Self::Failed
        )
    }
}

/// Pure, transport-independent Receiver protocol state machine (`PROTOCOL.md` §5.3).
#[derive(Debug, Clone)]
pub struct ReceiverTransferFsm {
    h_id: [u8; 32],
    phase: TransferWirePhase,
    offer: Option<TransferOffer>,
    offer_commitment: Option<[u8; 32]>,
    bao_root: Option<[u8; 32]>,
    last_hashed_bytes: u64,
}

impl ReceiverTransferFsm {
    pub fn new(h_id: [u8; 32]) -> Self {
        Self {
            h_id,
            phase: TransferWirePhase::AwaitingOffer,
            offer: None,
            offer_commitment: None,
            bao_root: None,
            last_hashed_bytes: 0,
        }
    }

    pub fn from_resume_start(
        negotiation: &crate::file_resume_wire::FileResumeNegotiation<'_>,
    ) -> Result<Self, ProtocolError> {
        let (offer, binding, root) = negotiation.streaming_parts()?;
        Ok(Self {
            phase: TransferWirePhase::Streaming,
            offer: Some(offer),
            offer_commitment: Some(binding),
            bao_root: Some(root),
            h_id: [0; 32],
            last_hashed_bytes: 0,
        })
    }

    pub fn phase(&self) -> TransferWirePhase {
        self.phase
    }

    pub fn offer_commitment(&self) -> Option<[u8; 32]> {
        self.offer_commitment
    }

    pub fn bao_root(&self) -> Option<[u8; 32]> {
        self.bao_root
    }

    pub fn on_offer(&mut self, offer: TransferOffer) -> Result<[u8; 32], ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingOffer, "TransferOffer")?;
        let commitment = transfer_offer_commitment(&self.h_id, &offer)?;
        self.offer = Some(offer);
        self.offer_commitment = Some(commitment);
        self.phase = TransferWirePhase::AwaitingConsent;
        Ok(commitment)
    }

    pub fn on_local_accept(&mut self) -> Result<TransferAccept, ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingConsent, "local accept")?;
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = TransferWirePhase::AwaitingReady;
        Ok(TransferAccept { transfer_id })
    }

    pub fn on_local_reject(
        &mut self,
        reason: TransferRejectReason,
    ) -> Result<TransferReject, ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingConsent, "local reject")?;
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = TransferWirePhase::Rejected;
        Ok(TransferReject {
            transfer_id,
            reason,
        })
    }

    /// Validate a sender `PrepareProgress` liveness heartbeat (not proof of hashing).
    pub fn on_prepare_progress(
        &mut self,
        msg: &TransferPrepareProgress,
    ) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingReady, "PrepareProgress")?;
        let offer = self.require_offer()?;
        check_id(offer.transfer_id, msg.transfer_id)?;
        if msg.hashed_bytes > offer.total_bytes {
            return Err(ProtocolError::Violation(
                "PrepareProgress hashed_bytes exceeds total_bytes".into(),
            ));
        }
        if msg.hashed_bytes <= self.last_hashed_bytes {
            return Err(ProtocolError::Violation(
                "PrepareProgress hashed_bytes must strictly increase".into(),
            ));
        }
        let delta = msg.hashed_bytes - self.last_hashed_bytes;
        if delta < MIN_PREPARE_PROGRESS_STEP_BYTES && msg.hashed_bytes < offer.total_bytes {
            return Err(ProtocolError::Violation(
                "PrepareProgress step below minimum chunk group increment".into(),
            ));
        }
        self.last_hashed_bytes = msg.hashed_bytes;
        Ok(())
    }

    pub fn on_ready(&mut self, msg: &TransferReady) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingReady, "TransferReady")?;
        let offer = self.require_offer()?;
        check_id(offer.transfer_id, msg.transfer_id)?;
        if msg.total_bytes != offer.total_bytes {
            return Err(ProtocolError::Violation(
                "TransferReady total_bytes does not match TransferOffer".into(),
            ));
        }
        verify_offer_commitment(&self.h_id, offer, &msg.offer_commitment)?;
        self.bao_root = Some(msg.bao_root);
        self.phase = TransferWirePhase::AwaitingStart;
        Ok(())
    }

    pub fn on_local_start(&mut self) -> Result<TransferStart, ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingStart, "local start")?;
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = TransferWirePhase::Streaming;
        Ok(TransferStart { transfer_id })
    }

    pub fn on_payload_verified(&mut self) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::Streaming, "payload verified")?;
        self.phase = TransferWirePhase::Finalizing;
        Ok(())
    }

    pub fn on_durably_finalized(
        &mut self,
        durability: CompletionDurability,
    ) -> Result<TransferComplete, ProtocolError> {
        self.on_durably_finalized_for_version(durability, crate::PROTOCOL_VERSION_V2)
    }

    pub fn on_durably_finalized_for_version(
        &mut self,
        durability: CompletionDurability,
        negotiated_version: u16,
    ) -> Result<TransferComplete, ProtocolError> {
        self.expect_phase(TransferWirePhase::Finalizing, "durable finalization")?;
        let (transfer_id, final_bytes) = {
            let offer = self.require_offer()?;
            (offer.transfer_id, offer.total_bytes)
        };
        let offer_commitment = self.offer_commitment.ok_or_else(|| {
            ProtocolError::Violation("missing offer_commitment at completion".into())
        })?;
        let bao_root = self
            .bao_root
            .ok_or_else(|| ProtocolError::Violation("missing bao_root at completion".into()))?;
        self.phase = TransferWirePhase::Completed;
        Ok(TransferComplete {
            transfer_id,
            offer_commitment,
            final_bytes,
            bao_root,
            durability: durability.for_wire_protocol_version(negotiated_version),
        })
    }

    pub fn on_remote_cancel(&mut self, msg: &TransferCancel) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received TransferCancel in terminal state".into(),
            ));
        }
        let offer = self.require_offer()?;
        check_id(offer.transfer_id, msg.transfer_id)?;
        self.phase = TransferWirePhase::Cancelled;
        Ok(())
    }

    pub fn on_local_cancel(
        &mut self,
        reason: TransferCancelReason,
    ) -> Result<TransferCancel, ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "cannot cancel transfer in terminal state".into(),
            ));
        }
        let transfer_id = self.require_offer()?.transfer_id;
        self.phase = TransferWirePhase::Cancelled;
        Ok(TransferCancel {
            transfer_id,
            reason,
        })
    }

    pub fn on_remote_error(&mut self, msg: &TransferErrorFrame) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received TransferError in terminal state".into(),
            ));
        }
        if let (Some(offer), Some(id)) = (&self.offer, msg.transfer_id) {
            check_id(offer.transfer_id, id)?;
        }
        self.phase = TransferWirePhase::Failed;
        Ok(())
    }

    fn require_offer(&self) -> Result<&TransferOffer, ProtocolError> {
        self.offer
            .as_ref()
            .ok_or_else(|| ProtocolError::Violation("no TransferOffer recorded".into()))
    }

    fn expect_phase(&self, expected: TransferWirePhase, action: &str) -> Result<(), ProtocolError> {
        if self.phase != expected {
            return Err(ProtocolError::Violation(format!(
                "invalid state transition for {action}: in {:?}, expected {expected:?}",
                self.phase
            )));
        }
        Ok(())
    }
}

pub(crate) fn check_id(expected: TransferId, actual: TransferId) -> Result<(), ProtocolError> {
    if expected != actual {
        return Err(ProtocolError::Violation("transfer_id mismatch".into()));
    }
    Ok(())
}
