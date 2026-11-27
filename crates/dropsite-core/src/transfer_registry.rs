use std::collections::BTreeMap;

use dropsite_identity::DeviceId;
use dropsite_protocol::TransferCancelReason;
use dropsite_transport::IrohRecvStream;
use tokio::sync::{oneshot, watch};

use crate::transfer_state::WireTransferKey;

struct ActiveTransferControl {
    peer_device_id: DeviceId,
    wire_key: WireTransferKey,
    consent_tx: Option<oneshot::Sender<bool>>,
    cancel_tx: watch::Sender<Option<TransferCancelReason>>,
}

/// Authoritative Core registry isolating transfers by authenticated `WireTransferKey`
/// `(peer_device_id, session_h_id, transfer_id)` while addressing UI/CLI commands by
/// globally unique monotonic `local_id`.
#[derive(Default)]
pub(crate) struct TransferRegistry {
    wire_to_local: BTreeMap<WireTransferKey, u64>,
    controls: BTreeMap<u64, ActiveTransferControl>,
    data_rendezvous: BTreeMap<WireTransferKey, oneshot::Sender<IrohRecvStream>>,
}

impl TransferRegistry {
    /// Register an inbound or outbound transfer. Rejects duplicate `WireTransferKey`
    /// within the same authenticated session without overwriting the existing entry.
    pub fn register(
        &mut self,
        wire_key: WireTransferKey,
        local_id: u64,
        consent_tx: Option<oneshot::Sender<bool>>,
    ) -> Result<watch::Receiver<Option<TransferCancelReason>>, ()> {
        if self.wire_to_local.contains_key(&wire_key) {
            return Err(());
        }
        let (cancel_tx, cancel_rx) = watch::channel(None);
        self.wire_to_local.insert(wire_key, local_id);
        self.controls.insert(
            local_id,
            ActiveTransferControl {
                peer_device_id: wire_key.peer_device_id,
                wire_key,
                consent_tx,
                cancel_tx,
            },
        );
        Ok(cancel_rx)
    }

    pub fn deliver_consent(&mut self, local_id: u64, accept: bool) -> bool {
        let Some(ctrl) = self.controls.get_mut(&local_id) else {
            return false;
        };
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

    /// Signal `TrustRevoked` to every pending and active transfer belonging to `peer_id`.
    /// Transfers already past the Slice 2 post-commit rename boundary ignore late cancel signals.
    pub fn revoke_peer(&mut self, peer_id: &DeviceId) -> usize {
        let mut count = 0;
        for ctrl in self.controls.values_mut() {
            if &ctrl.peer_device_id == peer_id {
                let _ = ctrl.cancel_tx.send(Some(TransferCancelReason::TrustRevoked));
                if let Some(tx) = ctrl.consent_tx.take() {
                    let _ = tx.send(false);
                }
                count += 1;
            }
        }
        count
    }

    /// Look up and consume a registered unidirectional data-stream rendezvous bound strictly
    /// to `(peer_device_id, session_h_id, transfer_id)`.
    pub fn take_data_rendezvous(
        &mut self,
        wire_key: &WireTransferKey,
    ) -> Option<oneshot::Sender<IrohRecvStream>> {
        self.data_rendezvous.remove(wire_key)
    }

    pub fn unregister(&mut self, local_id: u64) {
        if let Some(ctrl) = self.controls.remove(&local_id) {
            self.wire_to_local.remove(&ctrl.wire_key);
            self.data_rendezvous.remove(&ctrl.wire_key);
        }
    }
}
