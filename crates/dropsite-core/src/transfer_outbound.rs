use std::path::PathBuf;
use std::sync::Arc;

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, Capability, HandshakeRole, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V1,
    STREAM_KIND_TRANSFER_CONTROL, SenderTransferFsm, TransferCancelReason, TransferId,
    TransferMessage, TransferOffer,
};
use dropsite_transfers::PinnedSourceFile;
use dropsite_transport::ConnectionTicket;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_inbound_active::finalize_transfer_record;
use crate::transfer_outbound_active::{run_post_accept_sender, send_cancel};
use crate::transfer_state::{TransferDirection, TransferState, TransferView, WireTransferKey};
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, read_cbor_frame_with_timeout,
    run_identity_handshake_with_timeout, write_cbor_frame_with_timeout,
    write_stream_kind_with_timeout,
};

pub(crate) use crate::transfer_outbound_active::{allocate_local_transfer_id, pin_source_for_send};

/// Execute outbound single-file transfer offer & consent lifecycle (Slice 1) with explicit
/// deadlines, pre-offer source pinning, capability negotiation, and guaranteed permit release.
pub(crate) async fn run_outbound_transfer(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    source_path: PathBuf,
    pinned: PinnedSourceFile,
    outboard_bytes: u64,
    local_id: u64,
) {
    let mut tid_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut tid_bytes);
    let transfer_id = TransferId(tid_bytes);
    let tid_hex = transfer_id.to_hex();

    let mut view = TransferView {
        local_id,
        transfer_id_hex: tid_hex.clone(),
        direction: TransferDirection::Outbound,
        peer_device_id: dropsite_identity::DeviceId::from_ed25519_bytes([0u8; 32]),
        peer_label: String::new(),
        file_name: pinned.file_name().as_str().to_owned(),
        total_bytes: pinned.total_bytes(),
        bytes_prepared: 0,
        bytes_transferred: 0,
        state: TransferState::Offered,
        bao_root_hex: None,
    };

    let Ok(_conn_permit) = shared.budgets.try_acquire_connection() else {
        finalize_transfer_record(&shared, view, TransferState::Failed { reason: "max_connections reached".into() }).await;
        return;
    };

    let conn = match connect_ticket_with_timeout(&shared.endpoint, &ticket, shared.config.connect_timeout).await {
        Ok(c) => c,
        Err(e) => {
            finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
            return;
        }
    };

    let verified = match run_identity_handshake_with_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
        shared.config.advertise_single_file_transfer,
        shared.config.handshake_timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
            return;
        }
    };

    let peer_id = verified.remote_cert.device_id;
    view.peer_device_id = peer_id;
    view.peer_label = verified.remote_cert.device_label.clone();

    if !shared.trust.is_trusted(&peer_id).unwrap_or(false) {
        conn.close(6, b"local-not-trusted");
        finalize_transfer_record(&shared, view, TransferState::Failed { reason: "remote peer is not locally trusted".into() }).await;
        return;
    }

    if !verified.remote_caps.contains(&Capability::SingleFileTransferV1) {
        finalize_transfer_record(&shared, view, TransferState::Rejected { reason: "UnsupportedCapability".into() }).await;
        return;
    }

    let setup_timeout = shared.config.stream_setup_timeout;
    let (mut send, mut recv) = match open_bi_with_timeout(&conn, setup_timeout).await {
        Ok(s) => s,
        Err(e) => {
            finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
            return;
        }
    };
    if let Err(e) = write_stream_kind_with_timeout(&mut send, STREAM_KIND_TRANSFER_CONTROL, setup_timeout).await {
        finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
        return;
    }

    let offer = TransferOffer {
        version: PROTOCOL_VERSION_V1,
        transfer_id,
        file_name: pinned.file_name().as_str().to_owned(),
        total_bytes: pinned.total_bytes(),
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let Ok(mut fsm) = SenderTransferFsm::new(verified.h_id, offer.clone()) else {
        finalize_transfer_record(&shared, view, TransferState::Failed { reason: "failed to construct offer FSM".into() }).await;
        return;
    };

    let wire_key = WireTransferKey {
        peer_device_id: peer_id,
        session_h_id: verified.h_id,
        transfer_id,
    };
    let Ok(mut cancel_rx) = shared.transfer_registry.lock().await.register(wire_key, local_id, None) else {
        finalize_transfer_record(&shared, view, TransferState::Failed { reason: "duplicate local wire key".into() }).await;
        return;
    };

    let seq = mutate_snapshot(&shared, |st| {
        st.active_transfers.insert(local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
        seq,
        local_id,
        transfer_id_hex: tid_hex,
        state: TransferState::Offered,
    });

    if let Err(e) = write_cbor_frame_with_timeout(
        &mut send,
        &TransferMessage::Offer(offer),
        MAX_CONTROL_FRAME_BYTES,
        setup_timeout,
    )
    .await
    {
        finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
        return;
    }

    let final_state = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_cancel(&mut send, transfer_id, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        resp = read_cbor_frame_with_timeout::<TransferMessage>(
            &mut recv,
            MAX_CONTROL_FRAME_BYTES,
            shared.config.transfer_consent_timeout,
        ) => {
            match resp {
                Ok(TransferMessage::Accept(a)) => {
                    if fsm.on_accept(&a).is_err() {
                        TransferState::Failed { reason: "invalid TransferAccept".into() }
                    } else if let Err(e) = pinned.verify_unchanged(&source_path) {
                        send_cancel(&mut send, transfer_id, TransferCancelReason::SourceMutated, setup_timeout).await;
                        TransferState::Cancelled { reason: format!("SourceMutated: {e}") }
                    } else {
                        run_post_accept_sender(
                            &shared,
                            &mut view,
                            transfer_id,
                            outboard_bytes,
                            &mut send,
                            &mut recv,
                            &mut cancel_rx,
                        )
                        .await
                    }
                }
                Ok(TransferMessage::Reject(r)) => {
                    let _ = fsm.on_reject(&r);
                    TransferState::Rejected { reason: format!("{:?}", r.reason) }
                }
                Ok(TransferMessage::Cancel(c)) => {
                    let _ = fsm.on_remote_cancel(&c);
                    TransferState::Cancelled { reason: format!("{:?}", c.reason) }
                }
                Ok(TransferMessage::Error(e)) => TransferState::Failed { reason: format!("{:?}: {}", e.code, e.detail) },
                Ok(_) => TransferState::Failed { reason: "unexpected reply to TransferOffer".into() },
                Err(e) => TransferState::Failed { reason: e.to_string() },
            }
        }
    };

    finalize_transfer_record(&shared, view, final_state).await;
}
