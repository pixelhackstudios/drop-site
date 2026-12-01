use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, ErrorCode, FolderMessage, FolderOffer, HandshakeRole,
    MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V2, STREAM_KIND_FOLDER_CONTROL, SenderFolderFsm,
    TransferCancelReason, TransferId,
};
use dropsite_transfers::{OutboundPrepPermit, ScannedFolderPlan, TransferError};
use dropsite_transport::ConnectionTicket;
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, classify_folder_read_error,
    handle_terminal_or_bad_folder_sender_msg, send_folder_cancel, send_folder_protocol_error,
};
use crate::folder_outbound_active::run_post_accept_folder_sender;
use crate::transfer_inbound_active::finalize_transfer_record;
use crate::transfer_io::publish_transfer_state;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView, WireTransferKey};
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, run_identity_handshake_with_policy_timeout,
    write_stream_kind_with_timeout,
};

/// Execute an admitted outbound folder transfer.
///
/// Holds `prep_permit` across scanning, dialing, handshake, and offer consent until an
/// `ActiveTransferPermit` is acquired (or the attempt terminates), bounding queued scans and
/// pre-active tasks (`P1-04`). Trust revocation occurring during pre-authentication scanning is
/// enforced atomically right after `IdentityHandshake` via `attach_outbound_wire_if_trusted`
/// BEFORE opening `0x06` or sending `FolderOffer`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_outbound_folder_transfer(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    source_path: PathBuf,
    transfer_id: TransferId,
    mut view: TransferView,
    prep_permit: OutboundPrepPermit,
    mut cancel_rx: watch::Receiver<Option<TransferCancelReason>>,
) {
    let initial_cancel = *cancel_rx.borrow();
    if let Some(reason) = initial_cancel {
        drop(prep_permit);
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

    // 1. Cancellable folder scan off async workers (always join scan task so permits drop cleanly).
    let scan_cancel = Arc::new(AtomicBool::new(false));
    let mut scan_task = tokio::task::spawn_blocking({
        let path = source_path.clone();
        let budgets = shared.budgets.clone();
        let cf = scan_cancel.clone();
        move || ScannedFolderPlan::scan(&path, budgets, &cf)
    });
    let plan = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            scan_cancel.store(true, Ordering::SeqCst);
            let _ = scan_task.await;
            drop(prep_permit);
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = &mut scan_task => match res {
            Ok(Ok(p)) => Arc::new(p),
            Ok(Err(TransferError::Cancelled)) => {
                drop(prep_permit);
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
                return;
            }
            Ok(Err(e)) => {
                drop(prep_permit);
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
                return;
            }
            Err(e) => {
                drop(prep_permit);
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: format!("folder scan worker panicked: {e}") }).await;
                return;
            }
        }
    };

    view.file_name = plan.root_name().as_str().to_owned();
    view.total_bytes = plan.total_bytes();
    view.file_count = Some(plan.files().len() as u64);
    view.dir_count = Some(plan.dirs().len() as u64);
    view.manifest_bytes = Some(plan.manifest_bytes());
    publish_transfer_state(&shared, &mut view, TransferState::Offered).await;

    let Ok(_conn_permit) = shared.budgets.try_acquire_connection() else {
        drop(prep_permit);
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
            drop(prep_permit);
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = connect_ticket_with_timeout(&shared.endpoint, &ticket, shared.config.connect_timeout) => match res {
            Ok(c) => c,
            Err(e) => {
                drop(prep_permit);
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
                return;
            }
        }
    };

    let verified = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            conn.close(5, b"transfer-cancelled");
            drop(prep_permit);
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = run_identity_handshake_with_policy_timeout(
            &conn, shared.endpoint.local_principal(), &shared.identity,
            HandshakeRole::Initiator, shared.config.handshake_policy(), shared.config.handshake_timeout,
        ) => match res {
            Ok(v) => v,
            Err(e) => {
                drop(prep_permit);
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
    let attach_res = {
        let (decision, generation) = shared
            .admission_decision(peer_id, verified.supports_folder_resume())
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
            drop(prep_permit);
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
        Err(RegisterError::Cancelled(r)) => {
            conn.close(5, b"transfer-cancelled");
            drop(prep_permit);
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Cancelled {
                    reason: format!("{r:?}"),
                },
            )
            .await;
            return;
        }
        Err(_) => {
            drop(prep_permit);
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Failed {
                    reason: "failed to bind outbound folder transfer".into(),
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

    if !verified.supports_folder_transfer() {
        drop(prep_permit);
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
    let (mut raw_send, recv) = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            conn.close(5, b"transfer-cancelled");
            drop(prep_permit);
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            finalize_transfer_record(&shared, view, TransferState::Cancelled { reason: format!("{reason:?}") }).await;
            return;
        }
        res = open_bi_with_timeout(&conn, setup_timeout) => match res {
            Ok(s) => s,
            Err(e) => {
                drop(prep_permit);
                finalize_transfer_record(&shared, view, TransferState::Failed { reason: e.to_string() }).await;
                return;
            }
        }
    };
    if let Err(e) =
        write_stream_kind_with_timeout(&mut raw_send, STREAM_KIND_FOLDER_CONTROL, setup_timeout)
            .await
    {
        drop(prep_permit);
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
    let mut send = FolderControlFrameWriter::new(raw_send, MAX_CONTROL_FRAME_BYTES);
    let offer = FolderOffer {
        version: PROTOCOL_VERSION_V2,
        transfer_id,
        root_name: plan.root_name().as_str().to_owned(),
        file_count: plan.files().len() as u64,
        dir_count: plan.dirs().len() as u64,
        total_bytes: plan.total_bytes(),
        manifest_bytes: plan.manifest_bytes(),
        manifest_hash: plan.manifest_hash(),
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
    };
    let Ok(mut fsm) = SenderFolderFsm::new(verified.h_id, offer.clone()) else {
        drop(prep_permit);
        finalize_transfer_record(
            &shared,
            view,
            TransferState::Failed {
                reason: "failed to construct folder offer FSM".into(),
            },
        )
        .await;
        return;
    };
    if let Err(e) = send
        .write_cbor(&FolderMessage::Offer(offer.clone()), setup_timeout)
        .await
    {
        drop(prep_permit);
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

    let mut ctrl_rx =
        FolderControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES, shared.budgets.clone());
    let final_state = tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            drop(prep_permit);
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_folder_cancel(&mut send, transfer_id, reason, setup_timeout).await;
            TransferState::Cancelled { reason: format!("{reason:?}") }
        }
        resp = ctrl_rx.next_frame_with_timeout(shared.config.transfer_consent_timeout) => match resp {
            Ok(frame) => {
                if let Err(e) = frame.msg.validate_bounds() {
                    drop(prep_permit);
                    send_folder_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "bounds violation", setup_timeout).await;
                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                } else {
                    match frame.msg {
                        FolderMessage::Accept(a) => match fsm.on_accept(&a) {
                            Ok(()) => {
                                drop(frame._permit);
                                run_post_accept_folder_sender(
                                    &shared, &conn, plan, &mut fsm, &mut view, wire_key,
                                    verified.supports_folder_resume().then_some(offer),
                                    prep_permit, &mut send, &mut ctrl_rx, &mut cancel_rx,
                                )
                                .await
                            }
                            Err(e) => {
                                drop(prep_permit);
                                send_folder_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "invalid FolderAccept", setup_timeout).await;
                                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                            }
                        },
                        FolderMessage::Reject(r) => {
                            drop(prep_permit);
                            match fsm.on_reject(&r) {
                                Ok(()) => TransferState::Rejected { reason: format!("{:?}", r.reason) },
                                Err(e) => {
                                    send_folder_protocol_error(&mut send, Some(transfer_id), ErrorCode::ProtocolViolation, "invalid FolderReject", setup_timeout).await;
                                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                                }
                            }
                        }
                        other => {
                            drop(prep_permit);
                            handle_terminal_or_bad_folder_sender_msg(&mut fsm, &other, &mut send, transfer_id, setup_timeout, "AwaitingConsent").await
                        }
                    }
                }
            }
            Err(e) => {
                drop(prep_permit);
                classify_folder_read_error(e, &mut send, transfer_id, setup_timeout, "folder-offer-reply").await
            }
        }
    };

    finalize_transfer_record(&shared, view, final_state).await;
}
