use std::path::PathBuf;
use std::sync::Arc;

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, Capability, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES,
    PROTOCOL_VERSION_V1, STREAM_KIND_TRANSFER_CONTROL, SenderTransferFsm, TransferCancelReason,
    TransferId, TransferMessage, TransferOffer,
};
use dropsite_transfers::{OutboundPrepPermit, PinnedSourceFile};
use dropsite_transport::ConnectionTicket;
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::transfer_inbound_active::{finalize_transfer_record, send_protocol_error};
use crate::transfer_io::{ControlFrameReader, classify_control_read_error};
use crate::transfer_outbound_active::{run_post_accept_sender, send_cancel};
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView, WireTransferKey};
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, run_identity_handshake_with_policy_timeout,
    write_cbor_frame_with_timeout, write_stream_kind_with_timeout,
};

pub(crate) use crate::transfer_outbound_active::{allocate_local_transfer_id, pin_source_for_send};

/// Execute an already-registered outbound transfer (`P1-05`) with immediate cancellation during
/// connect/handshake/stream setup, trust-synchronized wire attachment (`P1-01`), and authoritative
/// FSM enforcement on every received frame (`P1-04`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_outbound_transfer(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    source_path: PathBuf,
    pinned: PinnedSourceFile,
    outboard_bytes: u64,
    transfer_id: TransferId,
    mut view: TransferView,
    prep_permit: OutboundPrepPermit,
    mut cancel_rx: watch::Receiver<Option<TransferCancelReason>>,
) {
    let initial_cancel = *cancel_rx.borrow();
    if let Some(reason) = initial_cancel {
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Cancelled {
                reason: format!("{reason:?}"),
            },
        )
        .await;
        return;
    }

    let Ok(_conn_permit) = shared.budgets.try_acquire_connection() else {
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Failed {
                reason: "max_connections reached".into(),
            },
        )
        .await;
        return;
    };

    let conn = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = connect_ticket_with_timeout(&shared.endpoint, &ticket, shared.config.connect_timeout) => match res {
            Ok(c) => c,
            Err(e) => {
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
                return;
            }
        }
    };

    let verified = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            conn.close(5, b"transfer-cancelled");
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = run_identity_handshake_with_policy_timeout(
            &conn,
            shared.endpoint.local_principal(),
            &shared.identity,
            HandshakeRole::Initiator,
            shared.config.handshake_policy(),
            shared.config.handshake_timeout,
        ) => match res {
            Ok(v) => v,
            Err(e) => {
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
                return;
            }
        }
    };

    let peer_id = verified.remote_cert.device_id;
    view.peer_device_id = peer_id;
    view.peer_label = verified.remote_cert.device_label.clone();

    let wire_key = WireTransferKey {
        peer_device_id: peer_id,
        session_h_id: verified.h_id,
        transfer_id,
    };
    // P1-01 & P1-06: Atomically verify peer trust & non-cancellation under lock, then drop the
    // mutex guard BEFORE matching and awaiting async cleanup (prevents self-deadlock).
    let attach_res = {
        let (decision, generation) = shared
            .admission_decision(peer_id, verified.supports_file_resume())
            .await;
        let mut reg = shared.transfer_registry.lock().await;
        let attached =
            reg.attach_outbound_wire_if_trusted(view.local_id, wire_key, || decision.trusted());
        if let (Ok(()), Some(generation)) = (&attached, generation) {
            reg.bind_resume_generation(view.local_id, generation);
        }
        attached
    };
    match attach_res {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            conn.close(6, b"local-not-trusted");
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Failed {
                    reason: "remote peer is not locally trusted".into(),
                },
            )
            .await;
            return;
        }
        Err(RegisterError::Cancelled(reason)) => {
            conn.close(5, b"transfer-cancelled");
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Cancelled {
                    reason: format!("{reason:?}"),
                },
            )
            .await;
            return;
        }
        Err(_) => {
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Failed {
                    reason: "failed to bind outbound transfer".into(),
                },
            )
            .await;
            return;
        }
    }

    mutate_snapshot(&shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;

    if !verified
        .remote_caps
        .contains(&Capability::SingleFileTransferV1)
    {
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Rejected {
                reason: "UnsupportedCapability".into(),
            },
        )
        .await;
        return;
    }

    let setup_timeout = shared.config.stream_setup_timeout;
    let (mut send, recv) = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            conn.close(5, b"transfer-cancelled");
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = open_bi_with_timeout(&conn, setup_timeout) => match res {
            Ok(s) => s,
            Err(e) => {
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
                return;
            }
        }
    };
    if let Err(e) =
        write_stream_kind_with_timeout(&mut send, STREAM_KIND_TRANSFER_CONTROL, setup_timeout).await
    {
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Failed {
                reason: e.to_string(),
            },
        )
        .await;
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
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Failed {
                reason: "failed to construct offer FSM".into(),
            },
        )
        .await;
        return;
    };

    if let Err(e) = write_cbor_frame_with_timeout(
        &mut send,
        &TransferMessage::Offer(offer),
        MAX_CONTROL_FRAME_BYTES,
        setup_timeout,
    )
    .await
    {
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Failed {
                reason: e.to_string(),
            },
        )
        .await;
        return;
    }

    let mut ctrl_rx = ControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES);
    let final_state = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_cancel(&mut send, transfer_id, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        resp = ctrl_rx.next_frame_with_timeout(shared.config.transfer_consent_timeout) => {
            match resp {
                Ok(msg) => {
                    if let Err(e) = msg.validate_bounds() {
                        send_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "bounds violation", setup_timeout).await;
                        TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                    } else {
                        match msg {
                            TransferMessage::Accept(a) => match fsm.on_accept(&a) {
                                Err(e) => {
                                    send_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "invalid TransferAccept", setup_timeout).await;
                                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                                }
                                Ok(()) => {
                                    let pinned_arc = Arc::new(pinned);
                                    let verify = pinned_arc.verify_unchanged(&source_path);
                                    if let Err(e) = verify {
                                        send_cancel(&mut send, transfer_id, TransferCancelReason::SourceMutated, setup_timeout).await;
                                        TransferState::Cancelled { reason: format!("SourceMutated: {e}") }
                                    } else {
                                        run_post_accept_sender(
                                            &shared,
                                            &conn,
                                            verified.supports_file_resume(),
                                            &source_path,
                                            pinned_arc,
                                            prep_permit,
                                            &mut fsm,
                                            &mut view,
                                            transfer_id,
                                            outboard_bytes,
                                            &mut send,
                                            &mut ctrl_rx,
                                            &mut cancel_rx,
                                        )
                                        .await
                                    }
                                }
                            },
                            TransferMessage::Reject(r) => match fsm.on_reject(&r) {
                                Ok(()) => TransferState::Rejected { reason: format!("{:?}", r.reason) },
                                Err(e) => {
                                    send_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "invalid TransferReject", setup_timeout).await;
                                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                                }
                            },
                            TransferMessage::Cancel(c) => match fsm.on_remote_cancel(&c) {
                                Ok(()) => TransferState::Cancelled { reason: format!("{:?}", c.reason) },
                                Err(e) => {
                                    send_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "invalid TransferCancel", setup_timeout).await;
                                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                                }
                            },
                            TransferMessage::Error(err) => match fsm.on_remote_error(&err) {
                                Ok(()) => TransferState::Failed { reason: format!("{:?}: {}", err.code, err.detail) },
                                Err(e) => {
                                    send_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "invalid TransferError", setup_timeout).await;
                                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                                }
                            },
                            _ => {
                                send_protocol_error(&mut send, Some(transfer_id), ErrorCode::InvalidStateTransition, "unexpected reply to TransferOffer", setup_timeout).await;
                                TransferState::Failed { reason: "ProtocolViolation: unexpected reply to TransferOffer".into() }
                            }
                        }
                    }
                }
                Err(e) => classify_control_read_error(e, &mut send, transfer_id, setup_timeout, "offer-reply").await,
            }
        }
    };

    finalize_transfer_record(&shared, view, final_state).await;
}
