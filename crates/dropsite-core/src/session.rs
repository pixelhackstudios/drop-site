use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dropsite_identity::{DeviceCertificate, DeviceId, TrustedDeviceRecord};
use dropsite_protocol::{
    ControlMessage, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES, ProtocolError,
    STREAM_KIND_CONTROL, STREAM_KIND_PAIRING,
};
use dropsite_transport::{ConnectionTicket, IrohConnection};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::oneshot;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::pairing::{PairingOutcome, execute_pairing_initiator, execute_pairing_responder};
use crate::state::{CoreEvent, PairingState, PendingPairingView};
use crate::wire::{
    read_cbor_frame, read_stream_kind, run_identity_handshake, write_cbor_frame, write_stream_kind,
};

pub(crate) async fn initiate_pairing(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
) -> Result<(), CoreError> {
    let conn = shared.endpoint.connect_ticket(&ticket).await?;
    let verified = run_identity_handshake(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
    )
    .await?;

    let peer_id = verified.remote_cert.device_id;
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let sid_hex = hex::encode(sid);

    shared
        .rate_limiter
        .lock()
        .await
        .try_begin(peer_id, sid_hex.clone())?;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_stream_kind(&mut send, STREAM_KIND_PAIRING).await?;

    let s_cb = shared.clone();
    let label = verified.remote_cert.device_label.clone();
    let sid_cb = sid_hex.clone();
    let outcome =
        execute_pairing_initiator(&conn, &mut send, &mut recv, &verified.h_id, sid, move |sas| {
            let (tx, rx) = oneshot::channel();
            let sas_display = sas.display_for_user();
            tokio::spawn(async move {
                register_pairing_prompt(&s_cb, sid_cb, peer_id, label, sas_display, tx).await;
            });
            rx
        })
        .await;

    finalize_pairing(&shared, &sid_hex, &verified.remote_cert, outcome).await
}

pub(crate) async fn handle_incoming_connection(
    shared: Arc<RuntimeShared>,
    conn: IrohConnection,
) -> Result<(), CoreError> {
    let verified = run_identity_handshake(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Responder,
    )
    .await?;

    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let kind = read_stream_kind(&mut recv).await?;
        match kind {
            STREAM_KIND_PAIRING => {
                let peer_id = verified.remote_cert.device_id;
                let temp_key = format!("in-{}", peer_id.short_hex());
                if let Err(e) = shared.rate_limiter.lock().await.try_begin(peer_id, temp_key) {
                    tracing::warn!(peer = %peer_id.short_hex(), error = %e, "pairing rate-limited");
                    conn.close(1, b"rate-limited");
                    return Err(e);
                }
                let s_cb = shared.clone();
                let label = verified.remote_cert.device_label.clone();
                let res =
                    execute_pairing_responder(&conn, &mut send, &mut recv, &verified.h_id, move |sid, sas| {
                        let (tx, rx) = oneshot::channel();
                        let sid_hex = hex::encode(sid);
                        let sas_display = sas.display_for_user();
                        tokio::spawn(async move {
                            register_pairing_prompt(&s_cb, sid_hex, peer_id, label, sas_display, tx)
                                .await;
                        });
                        rx
                    })
                    .await;
                match res {
                    Ok((sid, outcome)) => {
                        finalize_pairing(
                            &shared,
                            &hex::encode(sid),
                            &verified.remote_cert,
                            Ok(outcome),
                        )
                        .await?;
                    }
                    Err(e) => {
                        shared.rate_limiter.lock().await.finish(&peer_id, true);
                        conn.close(2, b"pairing-error");
                        return Err(e);
                    }
                }
            }
            STREAM_KIND_CONTROL => {
                let msg: ControlMessage =
                    read_cbor_frame(&mut recv, MAX_CONTROL_FRAME_BYTES).await?;
                let peer_id = verified.remote_cert.device_id;
                if !shared.trust.is_trusted(&peer_id)? {
                    write_cbor_frame(
                        &mut send,
                        &ControlMessage::Error(ErrorCode::NotTrusted),
                        MAX_CONTROL_FRAME_BYTES,
                    )
                    .await?;
                    let _ = send.finish();
                    continue;
                }
                if let ControlMessage::Ping { seq } = msg {
                    write_cbor_frame(&mut send, &ControlMessage::Pong { seq }, MAX_CONTROL_FRAME_BYTES)
                        .await?;
                    let _ = send.finish();
                }
            }
            _ => {
                conn.close(3, b"unknown-stream-kind");
                break;
            }
        }
    }
    Ok(())
}

async fn register_pairing_prompt(
    shared: &Arc<RuntimeShared>,
    session_id_hex: String,
    peer_device_id: DeviceId,
    peer_label: String,
    sas_display: String,
    tx: oneshot::Sender<bool>,
) {
    shared
        .pending_decisions
        .lock()
        .await
        .insert(session_id_hex.clone(), tx);
    let view = PendingPairingView {
        session_id_hex: session_id_hex.clone(),
        peer_device_id,
        peer_label: peer_label.clone(),
        sas_display: sas_display.clone(),
        state: PairingState::AwaitingUserConfirm,
    };
    let seq = mutate_snapshot(shared, |st| {
        st.pending_pairings.insert(session_id_hex.clone(), view);
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::PairingPrompt {
        seq,
        session_id_hex,
        peer_device_id,
        peer_label,
        sas_display,
    });
}

async fn finalize_pairing(
    shared: &Arc<RuntimeShared>,
    sid_hex: &str,
    peer_cert: &DeviceCertificate,
    outcome: Result<PairingOutcome, CoreError>,
) -> Result<(), CoreError> {
    let peer_id = peer_cert.device_id;
    shared.pending_decisions.lock().await.remove(sid_hex);
    match outcome {
        Ok(PairingOutcome::MutuallyAccepted) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            shared.trust.trust_device(TrustedDeviceRecord {
                device_id: peer_id,
                user_id: peer_cert.user_id,
                device_label: peer_cert.device_label.clone(),
                trusted_at_unix: now,
            })?;
            shared.rate_limiter.lock().await.finish(&peer_id, false);
            let list = shared.trust.list_trusted()?;
            let seq = mutate_snapshot(shared, |st| {
                st.pending_pairings.remove(sid_hex);
                st.trusted_devices = list;
            })
            .await;
            let _ = shared.event_tx.send(CoreEvent::PairingCompleted {
                seq,
                session_id_hex: sid_hex.into(),
                peer_device_id: peer_id,
            });
            let _ = shared.event_tx.send(CoreEvent::TrustChanged { seq });
            Ok(())
        }
        Ok(other) => {
            shared.rate_limiter.lock().await.finish(&peer_id, true);
            let reason = format!("{other:?}");
            let seq = mutate_snapshot(shared, |st| {
                st.pending_pairings.remove(sid_hex);
            })
            .await;
            let _ = shared.event_tx.send(CoreEvent::PairingFailed {
                seq,
                session_id_hex: sid_hex.into(),
                reason,
            });
            Ok(())
        }
        Err(e) => {
            shared.rate_limiter.lock().await.finish(&peer_id, true);
            let seq = mutate_snapshot(shared, |st| {
                st.pending_pairings.remove(sid_hex);
            })
            .await;
            let _ = shared.event_tx.send(CoreEvent::PairingFailed {
                seq,
                session_id_hex: sid_hex.into(),
                reason: e.to_string(),
            });
            Err(e)
        }
    }
}

pub(crate) async fn run_trusted_ping(
    shared: &Arc<RuntimeShared>,
    ticket: &ConnectionTicket,
    ping_seq: u64,
) -> Result<String, CoreError> {
    let conn = shared.endpoint.connect_ticket(ticket).await?;
    let verified = run_identity_handshake(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
    )
    .await?;
    let peer_id = verified.remote_cert.device_id;
    let (mut send, mut recv) = conn.open_bi().await?;
    write_stream_kind(&mut send, STREAM_KIND_CONTROL).await?;
    write_cbor_frame(
        &mut send,
        &ControlMessage::Ping { seq: ping_seq },
        MAX_CONTROL_FRAME_BYTES,
    )
    .await?;
    let _ = send.finish();

    let resp: ControlMessage = read_cbor_frame(&mut recv, MAX_CONTROL_FRAME_BYTES).await?;
    match resp {
        ControlMessage::Pong { seq } if seq == ping_seq => {
            let s = shared.state_lock.lock().await.seq;
            let _ = shared.event_tx.send(CoreEvent::PingSucceeded {
                seq: s,
                peer_device_id: peer_id,
                ping_seq,
            });
            Ok(format!("pong seq={seq} from {}", peer_id.short_hex()))
        }
        ControlMessage::Error(ErrorCode::NotTrusted) => {
            let s = shared.state_lock.lock().await.seq;
            let _ = shared.event_tx.send(CoreEvent::PeerNotTrusted {
                seq: s,
                peer_device_id: peer_id,
            });
            Err(CoreError::NotTrusted(peer_id))
        }
        other => Err(CoreError::Protocol(ProtocolError::Violation(format!(
            "unexpected control reply: {other:?}"
        )))),
    }
}
