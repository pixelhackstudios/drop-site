use std::sync::Arc;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ControlMessage, ErrorCode, HandshakeRole, MAX_CONTROL_FRAME_BYTES, ProtocolError,
    STREAM_KIND_CONTROL,
};
use dropsite_transport::{ConnectionTicket, IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::state::CoreEvent;
use crate::wire::{read_cbor_frame, run_identity_handshake, write_cbor_frame, write_stream_kind};

pub(crate) async fn handle_control_stream(
    shared: &Arc<RuntimeShared>,
    peer_id: DeviceId,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
) -> Result<(), CoreError> {
    let msg: ControlMessage = read_cbor_frame(recv, MAX_CONTROL_FRAME_BYTES).await?;
    if !shared.trust.is_trusted(&peer_id)? {
        write_cbor_frame(
            send,
            &ControlMessage::Error(ErrorCode::NotTrusted),
            MAX_CONTROL_FRAME_BYTES,
        )
        .await?;
        let _ = send.finish();
        return Ok(());
    }
    if let ControlMessage::Ping { seq } = msg {
        write_cbor_frame(send, &ControlMessage::Pong { seq }, MAX_CONTROL_FRAME_BYTES).await?;
        let _ = send.finish();
    }
    Ok(())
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

    // Mutual authorization: verify LOCAL trust of the authenticated remote DeviceId BEFORE issuing trusted ops.
    if !shared.trust.is_trusted(&peer_id)? {
        conn.close(6, b"local-not-trusted");
        return Err(CoreError::LocalNotTrusted(peer_id));
    }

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
