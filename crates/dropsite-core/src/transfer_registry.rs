use std::collections::BTreeMap;

use dropsite_identity::{DeviceId, TrustGeneration};
use dropsite_protocol::TransferCancelReason;
use dropsite_transport::IrohRecvStream;
use tokio::sync::{oneshot, watch};

use crate::transfer_state::{TransferKind, WireTransferKey};

pub(crate) enum IncomingDataStream {
    SingleFile(IrohRecvStream),
    Folder {
        header_frame: Vec<u8>,
        stream: IrohRecvStream,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterError {
    NotTrusted,
    DuplicateWireKey,
    Cancelled(TransferCancelReason),
    NotFound,
}

struct ActiveTransferControl {
    kind: TransferKind,
    peer_device_id: Option<DeviceId>,
    wire_key: Option<WireTransferKey>,
    consent_tx: Option<oneshot::Sender<bool>>,
    resume_generation: Option<TrustGeneration>,
    cancel_tx: watch::Sender<Option<TransferCancelReason>>,
}

/// Authoritative Core registry isolating transfers by authenticated `WireTransferKey`
/// `(peer_device_id, session_h_id, transfer_id)` and kind-scoped data rendezvous
/// `(WireTransferKey, TransferKind)` (`PROTOCOL.md` §5.1 & §6.1), serialized with `RevokeTrust`
/// so revocation cannot race against admission or activation (`P1-01`, `P1-05`).
#[derive(Default)]
pub(crate) struct TransferRegistry {
    wire_to_local: BTreeMap<WireTransferKey, u64>,
    controls: BTreeMap<u64, ActiveTransferControl>,
    data_rendezvous: BTreeMap<(WireTransferKey, TransferKind), oneshot::Sender<IncomingDataStream>>,
}

impl TransferRegistry {
    /// Atomically verify trust (under the same lock `RevokeTrust` holds) and register an inbound
    /// transfer. Rejects untrusted peers or duplicate `WireTransferKey` without overwriting state.
    pub fn register_inbound_if_trusted(
        &mut self,
        wire_key: WireTransferKey,
        kind: TransferKind,
        local_id: u64,
        consent_tx: impl Into<Option<oneshot::Sender<bool>>>,
        is_trusted: impl FnOnce() -> bool,
    ) -> Result<watch::Receiver<Option<TransferCancelReason>>, RegisterError> {
        if !is_trusted() {
            return Err(RegisterError::NotTrusted);
        }
        if self.wire_to_local.contains_key(&wire_key) {
            return Err(RegisterError::DuplicateWireKey);
        }
        let (cancel_tx, cancel_rx) = watch::channel(None);
        self.wire_to_local.insert(wire_key, local_id);
        self.controls.insert(
            local_id,
            ActiveTransferControl {
                kind,
                peer_device_id: Some(wire_key.peer_device_id),
                wire_key: Some(wire_key),
                consent_tx: consent_tx.into(),
                resume_generation: None,
                cancel_tx,
            },
        );
        Ok(cancel_rx)
    }

    /// Immediately register an outbound transfer upon accepted `SendFile` / `SendFolder` so it is
    /// observable and cancellable during scan, connection, and handshake setup (`P1-05`).
    pub fn register_outbound_early(
        &mut self,
        local_id: u64,
        kind: TransferKind,
    ) -> watch::Receiver<Option<TransferCancelReason>> {
        let (cancel_tx, cancel_rx) = watch::channel(None);
        self.controls.insert(
            local_id,
            ActiveTransferControl {
                kind,
                peer_device_id: None,
                wire_key: None,
                consent_tx: None,
                resume_generation: None,
                cancel_tx,
            },
        );
        cancel_rx
    }

    /// Atomically check cancellation and trust, then attach the authenticated `WireTransferKey`
    /// to a pre-registered outbound transfer (`P1-01`, `P1-05`).
    pub fn attach_outbound_wire_if_trusted(
        &mut self,
        local_id: u64,
        wire_key: WireTransferKey,
        is_trusted: impl FnOnce() -> bool,
    ) -> Result<(), RegisterError> {
        let Some(ctrl) = self.controls.get_mut(&local_id) else {
            return Err(RegisterError::NotFound);
        };
        if let Some(reason) = *ctrl.cancel_tx.borrow() {
            return Err(RegisterError::Cancelled(reason));
        }
        if !is_trusted() {
            return Err(RegisterError::NotTrusted);
        }
        if self.wire_to_local.contains_key(&wire_key) {
            return Err(RegisterError::DuplicateWireKey);
        }
        ctrl.peer_device_id = Some(wire_key.peer_device_id);
        ctrl.wire_key = Some(wire_key);
        self.wire_to_local.insert(wire_key, local_id);
        Ok(())
    }

    /// Atomically verify that `local_id` has not been cancelled/revoked and `peer_id` remains
    /// trusted before crossing consent-to-activation or accept-to-prepare boundaries (`P1-01`).
    pub fn check_active_and_trusted(
        &self,
        local_id: u64,
        is_trusted: impl FnOnce() -> bool,
    ) -> Result<(), RegisterError> {
        let Some(ctrl) = self.controls.get(&local_id) else {
            return Err(RegisterError::NotFound);
        };
        if let Some(reason) = *ctrl.cancel_tx.borrow() {
            return Err(RegisterError::Cancelled(reason));
        }
        if !is_trusted() {
            return Err(RegisterError::NotTrusted);
        }
        Ok(())
    }

    pub fn deliver_consent(&mut self, local_id: u64, accept: bool) -> bool {
        let Some(ctrl) = self.controls.get_mut(&local_id) else {
            return false;
        };
        if ctrl.cancel_tx.borrow().is_some() {
            ctrl.consent_tx.take();
            return false;
        }
        match ctrl.consent_tx.take() {
            Some(tx) => tx.send(accept).is_ok(),
            None => false,
        }
    }

    pub fn cancel_local(&mut self, local_id: u64, reason: TransferCancelReason) -> bool {
        let Some(ctrl) = self.controls.get_mut(&local_id) else {
            return false;
        };
        let _ = ctrl.cancel_tx.send(Some(reason));
        if let Some(tx) = ctrl.consent_tx.take() {
            let _ = tx.send(false);
        }
        true
    }

    /// The trust a registered transfer requires. Resume attempts are bound to the
    /// generation recorded in both peers' durable commitments.
    pub(crate) fn trust_requirement(&self, id: u64) -> crate::trust_gate::TrustRequirement {
        match self.controls.get(&id).and_then(|c| c.resume_generation) {
            Some(generation) => crate::trust_gate::TrustRequirement::Generation(generation),
            None => crate::trust_gate::TrustRequirement::Member,
        }
    }

    pub(crate) fn bind_resume_generation(&mut self, id: u64, generation: TrustGeneration) {
        if let Some(control) = self.controls.get_mut(&id) {
            control.resume_generation = Some(generation);
        }
    }

    pub(crate) fn transfer_trust_targets(&self) -> Vec<(u64, DeviceId, Option<TrustGeneration>)> {
        self.controls
            .iter()
            .filter_map(|(&id, control)| {
                match (
                    control.kind,
                    control.peer_device_id,
                    *control.cancel_tx.borrow(),
                ) {
                    (TransferKind::SingleFile, Some(peer), None)
                    | (TransferKind::Folder, Some(peer), None)
                        if control.kind == TransferKind::SingleFile
                            || control.resume_generation.is_some() =>
                    {
                        Some((id, peer, control.resume_generation))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    pub(crate) fn revoke_observed_transfer(&mut self, id: u64, peer: DeviceId) {
        if self.controls.get(&id).is_some_and(|control| {
            control.peer_device_id == Some(peer) && control.cancel_tx.borrow().is_none()
        }) {
            self.cancel_local(id, TransferCancelReason::TrustRevoked);
        }
    }

    /// Signal `TrustRevoked` to every pending and active transfer belonging to `peer_id`.
    /// Must be called under `transfer_registry` lock alongside `trust.revoke_device` (`P1-01`).
    pub fn revoke_peer(&mut self, peer_id: &DeviceId) -> usize {
        let mut count = 0;
        for ctrl in self.controls.values_mut() {
            if ctrl.peer_device_id.as_ref() == Some(peer_id) {
                let _ = ctrl
                    .cancel_tx
                    .send(Some(TransferCancelReason::TrustRevoked));
                if let Some(tx) = ctrl.consent_tx.take() {
                    let _ = tx.send(false);
                }
                count += 1;
            }
        }
        count
    }

    pub fn register_data_rendezvous(
        &mut self,
        wire_key: WireTransferKey,
        kind: TransferKind,
    ) -> oneshot::Receiver<IncomingDataStream> {
        let (tx, rx) = oneshot::channel();
        self.data_rendezvous.insert((wire_key, kind), tx);
        rx
    }

    pub fn take_data_rendezvous(
        &mut self,
        wire_key: &WireTransferKey,
        kind: TransferKind,
    ) -> Option<oneshot::Sender<IncomingDataStream>> {
        self.data_rendezvous.remove(&(*wire_key, kind))
    }

    pub fn unregister(&mut self, local_id: u64) {
        if let Some(ctrl) = self.controls.remove(&local_id)
            && let Some(wire_key) = ctrl.wire_key
        {
            self.wire_to_local.remove(&wire_key);
            self.data_rendezvous.remove(&(wire_key, ctrl.kind));
        }
    }
}
