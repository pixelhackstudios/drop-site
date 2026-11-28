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
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, read_cbor_frame_with_timeout,
    run_identity_handshake_with_policy_timeout, write_cbor_frame_with_timeout,
    write_stream_kind_with_timeout,
};

pub(crate) async fn handle_control_stream(
    shared: &Arc<RuntimeShared>,
    peer_id: DeviceId,
    send: &mut IrohSendStream,
    recv: &mut IrohRecvStream,
) -> Result<(), CoreError> {
    let deadline = shared.config.stream_setup_timeout;
    let msg: ControlMessage =
        read_cbor_frame_with_timeout(recv, MAX_CONTROL_FRAME_BYTES, deadline).await?;
    if !shared
        .trust_blocking(move |trust| trust.is_trusted(&peer_id))
        .await?
    {
        write_cbor_frame_with_timeout(
            send,
            &ControlMessage::Error(ErrorCode::NotTrusted),
            MAX_CONTROL_FRAME_BYTES,
            deadline,
        )
        .await?;
        let _ = send.finish();
        return Ok(());
    }
    if let ControlMessage::Ping { seq } = msg {
        write_cbor_frame_with_timeout(
            send,
            &ControlMessage::Pong { seq },
            MAX_CONTROL_FRAME_BYTES,
            deadline,
        )
        .await?;
        let _ = send.finish();
    }
    Ok(())
}

pub(crate) async fn run_trusted_ping(
    shared: &Arc<RuntimeShared>,
    ticket: &ConnectionTicket,
    ping_seq: u64,
) -> Result<String, CoreError> {
    let _conn_permit = shared.budgets.try_acquire_connection()?;
    let conn = connect_ticket_with_timeout(&shared.endpoint, ticket, shared.config.connect_timeout)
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

    // Mutual authorization: verify LOCAL trust of the authenticated remote DeviceId BEFORE issuing trusted ops.
    if !shared
        .trust_blocking(move |trust| trust.is_trusted(&peer_id))
        .await?
    {
        conn.close(6, b"local-not-trusted");
        return Err(CoreError::LocalNotTrusted(peer_id));
    }

    let deadline = shared.config.stream_setup_timeout;
    let (mut send, mut recv) = open_bi_with_timeout(&conn, deadline).await?;
    write_stream_kind_with_timeout(&mut send, STREAM_KIND_CONTROL, deadline).await?;
    write_cbor_frame_with_timeout(
        &mut send,
        &ControlMessage::Ping { seq: ping_seq },
        MAX_CONTROL_FRAME_BYTES,
        deadline,
    )
    .await?;
    let _ = send.finish();

    let resp: ControlMessage =
        read_cbor_frame_with_timeout(&mut recv, MAX_CONTROL_FRAME_BYTES, deadline).await?;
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
