use std::sync::Arc;

use dropsite_identity::DeviceCertificate;
use dropsite_protocol::{
    ErrorCode, FolderErrorFrame, FolderMessage, HandshakeRole, MAX_CONTROL_FRAME_BYTES,
    STREAM_KIND_CONTROL, STREAM_KIND_FOLDER_CONTROL, STREAM_KIND_PAIRING,
    STREAM_KIND_TRANSFER_CONTROL, STREAM_KIND_TRANSFER_DATA,
};
use dropsite_transfers::ConnectionPermit;
use dropsite_transport::{ConnectionTicket, IrohConnection};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::oneshot;

use crate::CoreError;
use crate::control::handle_control_stream;
use crate::engine::RuntimeShared;
use crate::pairing::{PairingOutcome, execute_pairing_initiator};
use crate::pairing_session::{finalize_pairing, handle_inbound_pairing, register_pairing_prompt};
use crate::transfer_inbound::handle_inbound_transfer_control;
use crate::transfer_inbound_active::handle_inbound_transfer_data;
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, read_stream_kind_with_timeout,
    run_identity_handshake_with_policy_timeout, write_cbor_frame_with_timeout,
    write_stream_kind_with_timeout,
};

pub(crate) async fn initiate_pairing(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
) -> Result<(), CoreError> {
    let _conn_permit = shared.budgets.try_acquire_connection()?;
    let conn =
        connect_ticket_with_timeout(&shared.endpoint, &ticket, shared.config.connect_timeout)
            .await?;
    let verified = run_identity_handshake_with_policy_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
        shared.config.handshake_policy(),
        shared.config.handshake_timeout,
    )
    .await?;

    let peer_id = verified.remote_cert.device_id;
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let sid_hex = hex::encode(sid);
    let (cancel_tx, cancel_rx) = oneshot::channel();
    shared
        .rate_limiter
        .lock()
        .await
        .try_begin_outbound(peer_id, sid_hex.clone(), Some(cancel_tx))?;

    // Every error after slot acquisition MUST flow through `finalize_pairing` to guarantee cleanup.
    let outcome = run_outbound_stream(
        &shared,
        &conn,
        &verified.h_id,
        &verified.remote_cert,
        sid,
        &sid_hex,
        cancel_rx,
    )
    .await;
    if matches!(
        outcome,
        Ok(PairingOutcome::TimedOut | PairingOutcome::YieldedToInbound)
    ) {
        conn.close(5, b"pairing-ended");
    }
    finalize_pairing(&shared, &sid_hex, &sid_hex, &verified.remote_cert, outcome).await
}

async fn run_outbound_stream(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    h_id: &[u8; 32],
    peer_cert: &DeviceCertificate,
    sid: [u8; 16],
    sid_hex: &str,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<PairingOutcome, CoreError> {
    let deadline = shared.config.stream_setup_timeout;
    let (mut send, mut recv) = open_bi_with_timeout(conn, deadline).await?;
    write_stream_kind_with_timeout(&mut send, STREAM_KIND_PAIRING, deadline).await?;
    let s_cb = shared.clone();
    let peer_id = peer_cert.device_id;
    let label = peer_cert.device_label.clone();
    let sid_cb = sid_hex.to_owned();
    execute_pairing_initiator(
        conn,
        &mut send,
        &mut recv,
        h_id,
        sid,
        shared.config.pairing_timeout,
        cancel_rx,
        move |sas| async move {
            let (tx, rx) = oneshot::channel();
            register_pairing_prompt(&s_cb, sid_cb, peer_id, label, sas.display_for_user(), tx)
                .await;
            rx.await.unwrap_or(false)
        },
    )
    .await
}

pub(crate) async fn handle_incoming_connection(
    shared: Arc<RuntimeShared>,
    conn: IrohConnection,
    conn_permit: ConnectionPermit,
) -> Result<(), CoreError> {
    // Share `ConnectionPermit` across every spawned stream task so the connection slot
    // stays accounted for until BOTH the accept loop and all spawned stream handlers exit.
    let conn_permit = Arc::new(conn_permit);
    let verified = run_identity_handshake_with_policy_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Responder,
        shared.config.handshake_policy(),
        shared.config.handshake_timeout,
    )
    .await?;
    let peer_id = verified.remote_cert.device_id;

    loop {
        tokio::select! {
            bi = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = bi else { break; };
                let Ok(admission) = shared.budgets.try_acquire_pre_offer_stream(peer_id) else {
                    tracing::warn!(peer = %peer_id.short_hex(), "pre-offer stream budget reached; stopping bi-stream");
                    let _ = send.reset(1);
                    let _ = recv.stop(1);
                    continue;
                };
                let s = shared.clone();
                let c = conn.clone();
                let v = verified.clone();
                let _conn_hold = conn_permit.clone();
                tokio::spawn(async move {
                    let _hold = _conn_hold;
                    let Ok(kind) = read_stream_kind_with_timeout(&mut recv, s.config.stream_setup_timeout).await else {
                        let _ = send.reset(2);
                        let _ = recv.stop(2);
                        return;
                    };
                    match kind {
                        STREAM_KIND_PAIRING => {
                            let _ = handle_inbound_pairing(&s, &c, &v.h_id, &v.remote_cert, &mut send, &mut recv, admission).await;
                        }
                        STREAM_KIND_CONTROL => {
                            // Keep `admission` held for the entire control stream lifecycle (P1-03).
                            let _admission = admission;
                            let _ = handle_control_stream(&s, v.remote_cert.device_id, &mut send, &mut recv).await;
                        }
                        STREAM_KIND_TRANSFER_CONTROL => {
                            let _ = handle_inbound_transfer_control(s, v, send, recv, admission).await;
                        }
                        STREAM_KIND_FOLDER_CONTROL => {
                            // Pre-decode trust gate + mutual capability gate (folder transfer runtime completes in Slice 3).
                            let _admission = admission;
                            let trusted = s.trust.is_trusted(&v.remote_cert.device_id).unwrap_or(false);
                            let (code, detail) = if !trusted {
                                (ErrorCode::NotTrusted, "peer device is not trusted")
                            } else {
                                (ErrorCode::UnsupportedCapability, "folder transfer not supported on this build")
                            };
                            let err = FolderMessage::Error(FolderErrorFrame {
                                transfer_id: None,
                                code,
                                detail: detail.into(),
                            });
                            let _ = write_cbor_frame_with_timeout(&mut send, &err, MAX_CONTROL_FRAME_BYTES, s.config.stream_setup_timeout).await;
                            let _ = send.finish();
                        }
                        _ => {
                            c.close(3, b"unknown-stream-kind");
                        }
                    }
                });
            }
            uni = conn.accept_uni() => {
                let Ok(mut recv) = uni else { break; };
                let Ok(admission) = shared.budgets.try_acquire_pre_offer_stream(peer_id) else {
                    tracing::warn!(peer = %peer_id.short_hex(), "pre-offer stream budget reached; stopping uni-stream");
                    let _ = recv.stop(1);
                    continue;
                };
                let s = shared.clone();
                let h_id = verified.h_id;
                let _conn_hold = conn_permit.clone();
                tokio::spawn(async move {
                    let _hold = _conn_hold;
                    let Ok(kind) = read_stream_kind_with_timeout(&mut recv, s.config.stream_setup_timeout).await else {
                        let _ = recv.stop(2);
                        return;
                    };
                    if kind == STREAM_KIND_TRANSFER_DATA {
                        handle_inbound_transfer_data(s, peer_id, h_id, recv, admission).await;
                    } else {
                        // Reject unknown uni-streams and STREAM_KIND_FOLDER_DATA until Slice 3.
                        let _ = recv.stop(3);
                    }
                });
            }
        }
    }
    Ok(())
}
