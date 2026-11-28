use subtle::ConstantTimeEq;

use crate::ProtocolError;
use crate::transfer::{
    CompletionDurability, TransferAccept, TransferCancel, TransferCancelReason, TransferComplete,
    TransferErrorFrame, TransferOffer, TransferReady, TransferReject, TransferStart,
    transfer_offer_commitment,
};
use crate::transfer_fsm::{TransferWirePhase, check_id};

/// Pure, transport-independent Sender protocol state machine (`PROTOCOL.md` §5.3).
#[derive(Debug, Clone)]
pub struct SenderTransferFsm {
    offer: TransferOffer,
    offer_commitment: [u8; 32],
    phase: TransferWirePhase,
    bao_root: Option<[u8; 32]>,
}

impl SenderTransferFsm {
    pub fn new(h_id: [u8; 32], offer: TransferOffer) -> Result<Self, ProtocolError> {
        let offer_commitment = transfer_offer_commitment(&h_id, &offer)?;
        Ok(Self {
            offer,
            offer_commitment,
            phase: TransferWirePhase::AwaitingConsent,
            bao_root: None,
        })
    }

    pub fn from_resume_start(
        negotiation: &crate::file_resume_wire::FileResumeNegotiation<'_>,
    ) -> Result<Self, ProtocolError> {
        let (offer, binding, root) = negotiation.streaming_parts()?;
        Ok(Self {
            phase: TransferWirePhase::Streaming,
            offer,
            offer_commitment: binding,
            bao_root: Some(root),
        })
    }

    pub fn phase(&self) -> TransferWirePhase {
        self.phase
    }

    pub fn offer_commitment(&self) -> [u8; 32] {
        self.offer_commitment
    }

    pub fn on_accept(&mut self, msg: &TransferAccept) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingConsent, "TransferAccept")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        self.phase = TransferWirePhase::AwaitingReady;
        Ok(())
    }

    pub fn on_reject(&mut self, msg: &TransferReject) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingConsent, "TransferReject")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        self.phase = TransferWirePhase::Rejected;
        Ok(())
    }

    pub fn on_local_ready(&mut self, bao_root: [u8; 32]) -> Result<TransferReady, ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingReady, "local ready")?;
        self.bao_root = Some(bao_root);
        self.phase = TransferWirePhase::AwaitingStart;
        Ok(TransferReady {
            transfer_id: self.offer.transfer_id,
            offer_commitment: self.offer_commitment,
            bao_root,
            total_bytes: self.offer.total_bytes,
        })
    }

    pub fn on_start(&mut self, msg: &TransferStart) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::AwaitingStart, "TransferStart")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        self.phase = TransferWirePhase::Streaming;
        Ok(())
    }

    pub fn on_stream_finished(&mut self) -> Result<(), ProtocolError> {
        self.expect_phase(TransferWirePhase::Streaming, "stream finished")?;
        self.phase = TransferWirePhase::Finalizing;
        Ok(())
    }

    pub fn on_complete(
        &mut self,
        msg: &TransferComplete,
    ) -> Result<CompletionDurability, ProtocolError> {
        self.expect_phase(TransferWirePhase::Finalizing, "TransferComplete")?;
        check_id(self.offer.transfer_id, msg.transfer_id)?;
        if msg.final_bytes != self.offer.total_bytes {
            return Err(ProtocolError::Violation(
                "TransferComplete final_bytes does not match offer".into(),
            ));
        }
        if !bool::from(msg.offer_commitment.ct_eq(&self.offer_commitment)) {
            return Err(ProtocolError::CryptoFailed(
                "TransferComplete offer_commitment mismatch".into(),
            ));
        }
        let expected_root = self
            .bao_root
            .ok_or_else(|| ProtocolError::Violation("missing committed bao_root".into()))?;
        if !bool::from(msg.bao_root.ct_eq(&expected_root)) {
            return Err(ProtocolError::CryptoFailed(
                "TransferComplete bao_root mismatch".into(),
            ));
        }
        self.phase = TransferWirePhase::Completed;
        Ok(msg.durability)
    }

    pub fn on_remote_cancel(&mut self, msg: &TransferCancel) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received TransferCancel in terminal state".into(),
            ));
        }
        check_id(self.offer.transfer_id, msg.transfer_id)?;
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
        self.phase = TransferWirePhase::Cancelled;
        Ok(TransferCancel {
            transfer_id: self.offer.transfer_id,
            reason,
        })
    }

    pub fn on_remote_error(&mut self, msg: &TransferErrorFrame) -> Result<(), ProtocolError> {
        if self.phase.is_terminal() {
            return Err(ProtocolError::Violation(
                "received TransferError in terminal state".into(),
            ));
        }
        if let Some(id) = msg.transfer_id {
            check_id(self.offer.transfer_id, id)?;
        }
        self.phase = TransferWirePhase::Failed;
        Ok(())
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
