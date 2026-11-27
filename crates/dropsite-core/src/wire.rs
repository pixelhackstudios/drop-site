use std::time::Duration;

use dropsite_identity::{DeviceCertificate, LocalIdentity, SecretBytes};
use dropsite_protocol::{
    Capability, HandshakeRole, IdentityHello, IdentityProof, MAX_HANDSHAKE_FRAME_BYTES,
    PROTOCOL_VERSION_V1, ProtocolError, STREAM_KIND_HANDSHAKE, decode_bounded, encode_cde_bounded,
    identity_transcript_hash, sign_identity_proof, verify_identity_proof,
};
use dropsite_transport::{
    ConnectionTicket, IrohConnection, IrohEndpoint, IrohRecvStream, IrohSendStream,
    TransportPrincipal,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::CoreError;

#[derive(Debug, Clone)]
pub struct VerifiedPeerSession {
    pub remote_cert: DeviceCertificate,
    pub h_id: [u8; 32],
    pub negotiated_version: u16,
    pub remote_caps: Vec<Capability>,
}

pub async fn connect_ticket_with_timeout(
    endpoint: &IrohEndpoint,
    ticket: &ConnectionTicket,
    deadline: Duration,
) -> Result<IrohConnection, CoreError> {
    tokio::time::timeout(deadline, endpoint.connect_ticket(ticket))
        .await
        .map_err(|_| CoreError::TimedOut("outbound QUIC connect timed out".into()))?
        .map_err(Into::into)
}

pub async fn open_bi_with_timeout(
    conn: &IrohConnection,
    deadline: Duration,
) -> Result<(IrohSendStream, IrohRecvStream), CoreError> {
    tokio::time::timeout(deadline, conn.open_bi())
        .await
        .map_err(|_| CoreError::TimedOut("open_bi stream setup timed out".into()))?
        .map_err(Into::into)
}

pub async fn write_stream_kind(send: &mut IrohSendStream, kind: u8) -> Result<(), CoreError> {
    send.write_all(&[kind]).await?;
    Ok(())
}

pub async fn write_stream_kind_with_timeout(
    send: &mut IrohSendStream,
    kind: u8,
    deadline: Duration,
) -> Result<(), CoreError> {
    tokio::time::timeout(deadline, write_stream_kind(send, kind))
        .await
        .map_err(|_| CoreError::TimedOut("write stream kind timed out".into()))?
}

pub async fn read_stream_kind(recv: &mut IrohRecvStream) -> Result<u8, CoreError> {
    let mut b = [0u8; 1];
    recv.read_exact(&mut b).await?;
    Ok(b[0])
}

pub async fn read_stream_kind_with_timeout(
    recv: &mut IrohRecvStream,
    deadline: Duration,
) -> Result<u8, CoreError> {
    tokio::time::timeout(deadline, read_stream_kind(recv))
        .await
        .map_err(|_| CoreError::TimedOut("read stream kind timed out".into()))?
}

pub async fn write_cbor_frame<T: Serialize>(
    send: &mut IrohSendStream,
    val: &T,
    max_bytes: usize,
) -> Result<(), CoreError> {
    let bytes = encode_cde_bounded(val, max_bytes)?;
    let len = (bytes.len() as u32).to_be_bytes();
    send.write_all(&len).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

pub async fn write_cbor_frame_with_timeout<T: Serialize>(
    send: &mut IrohSendStream,
    val: &T,
    max_bytes: usize,
    deadline: Duration,
) -> Result<(), CoreError> {
    tokio::time::timeout(deadline, write_cbor_frame(send, val, max_bytes))
        .await
        .map_err(|_| CoreError::TimedOut("write CBOR frame timed out".into()))?
}

pub async fn read_cbor_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
) -> Result<T, CoreError> {
    let mut len_b = [0u8; 4];
    recv.read_exact(&mut len_b).await?;
    let len = u32::from_be_bytes(len_b) as usize;
    if len > max_bytes {
        return Err(ProtocolError::FrameTooLarge {
            actual: len,
            limit: max_bytes,
        }
        .into());
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(decode_bounded(&buf, max_bytes)?)
}

pub async fn read_cbor_frame_with_timeout<T: for<'de> Deserialize<'de>>(
    recv: &mut IrohRecvStream,
    max_bytes: usize,
    deadline: Duration,
) -> Result<T, CoreError> {
    tokio::time::timeout(deadline, read_cbor_frame(recv, max_bytes))
        .await
        .map_err(|_| CoreError::TimedOut("read CBOR frame timed out".into()))?
}

/// Run the 1-RTT session-bound `IdentityHandshake` (`PROTOCOL.md` §3, `INV-SEC-02`) with M1.1 caps.
pub async fn run_identity_handshake(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
) -> Result<VerifiedPeerSession, CoreError> {
    run_identity_handshake_with_caps(conn, local_tp, local_id, role, false).await
}

pub async fn run_identity_handshake_with_timeout(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
    advertise_single_file_transfer: bool,
    deadline: Duration,
) -> Result<VerifiedPeerSession, CoreError> {
    tokio::time::timeout(
        deadline,
        run_identity_handshake_with_caps(
            conn,
            local_tp,
            local_id,
            role,
            advertise_single_file_transfer,
        ),
    )
    .await
    .map_err(|_| {
        conn.close(5, b"handshake-timeout");
        CoreError::TimedOut("identity handshake timed out".into())
    })?
}

/// Run `IdentityHandshake` with explicit capability advertisement control.
pub async fn run_identity_handshake_with_caps(
    conn: &IrohConnection,
    local_tp: TransportPrincipal,
    local_id: &LocalIdentity,
    role: HandshakeRole,
    advertise_single_file_transfer: bool,
) -> Result<VerifiedPeerSession, CoreError> {
    let (mut send, mut recv) = match role {
        HandshakeRole::Initiator => {
            let (mut s, r) = conn.open_bi().await?;
            write_stream_kind(&mut s, STREAM_KIND_HANDSHAKE).await?;
            (s, r)
        }
        HandshakeRole::Responder => {
            let (s, mut r) = conn.accept_bi().await?;
            let kind = read_stream_kind(&mut r).await?;
            if kind != STREAM_KIND_HANDSHAKE {
                return Err(ProtocolError::Violation(format!(
                    "expected handshake stream kind {STREAM_KIND_HANDSHAKE}, got {kind}"
                ))
                .into());
            }
            (s, r)
        }
    };

    let tls_raw = conn.export_keying_material(b"dropsite-v1-identity-bind", &[])?;
    let tls_secret = SecretBytes::new(tls_raw.to_vec());

    let mut supported_caps = vec![Capability::PairingV1, Capability::StatusPingV1];
    if advertise_single_file_transfer {
        supported_caps.push(Capability::SingleFileTransferV1);
    }

    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let my_hello = IdentityHello {
        version: PROTOCOL_VERSION_V1,
        role,
        supported_versions: vec![PROTOCOL_VERSION_V1],
        supported_caps,
        nonce,
        cert: local_id.certificate().clone(),
    };

    let peer_hello: IdentityHello = match role {
        HandshakeRole::Initiator => {
            write_cbor_frame(&mut send, &my_hello, MAX_HANDSHAKE_FRAME_BYTES).await?;
            read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?
        }
        HandshakeRole::Responder => {
            let ph = read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
            write_cbor_frame(&mut send, &my_hello, MAX_HANDSHAKE_FRAME_BYTES).await?;
            ph
        }
    };

    if peer_hello.role != role.opposite() {
        return Err(ProtocolError::Violation("handshake role collision".into()).into());
    }
    if !peer_hello.supported_versions.contains(&PROTOCOL_VERSION_V1) {
        return Err(ProtocolError::Violation("incompatible protocol version".into()).into());
    }

    let remote_tp = conn.remote_principal();
    let (init_tp, resp_tp, init_hello, resp_hello) = match role {
        HandshakeRole::Initiator => (local_tp, remote_tp, &my_hello, &peer_hello),
        HandshakeRole::Responder => (remote_tp, local_tp, &peer_hello, &my_hello),
    };
    let tls_arr: [u8; 32] = tls_secret
        .as_bytes()
        .try_into()
        .map_err(|_| ProtocolError::CryptoFailed("invalid tls exporter length".into()))?;
    let h_id = identity_transcript_hash(
        PROTOCOL_VERSION_V1,
        init_tp.as_bytes(),
        resp_tp.as_bytes(),
        init_hello,
        resp_hello,
        &tls_arr,
    )?;

    let my_proof = sign_identity_proof(local_id, role, &h_id);
    let peer_proof: IdentityProof = match role {
        HandshakeRole::Initiator => {
            write_cbor_frame(&mut send, &my_proof, MAX_HANDSHAKE_FRAME_BYTES).await?;
            read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?
        }
        HandshakeRole::Responder => {
            let pp = read_cbor_frame(&mut recv, MAX_HANDSHAKE_FRAME_BYTES).await?;
            write_cbor_frame(&mut send, &my_proof, MAX_HANDSHAKE_FRAME_BYTES).await?;
            pp
        }
    };

    verify_identity_proof(&peer_hello, &peer_proof, role.opposite(), &h_id)?;
    let _ = send.finish();

    tracing::info!(
        peer_device = %peer_hello.cert.device_id.short_hex(),
        "identity handshake verified"
    );
    Ok(VerifiedPeerSession {
        remote_cert: peer_hello.cert,
        h_id,
        negotiated_version: PROTOCOL_VERSION_V1,
        remote_caps: peer_hello.supported_caps,
    })
}
