//! Receiver-initiated retry intent (`PROTOCOL.md` §7).
//!
//! Either user may select Retry, but only the original sender initiates the
//! retry handshake. A receiver selection becomes an `Intent` frame on a fresh
//! authenticated session. The sender checks its own durable record and trust,
//! then runs its ordinary retry against the ticket. Duplicate intents
//! coalesce into the sender's single in-flight attempt.

use std::sync::Arc;

use dropsite_protocol::file_resume::FileResumeId;
use dropsite_protocol::file_resume_wire::{FileResumeFrame, FileResumeMessage};
use dropsite_protocol::{
    HandshakeRole, MAX_CONTROL_FRAME_BYTES, ProtocolError, STREAM_KIND_TRANSFER_CONTROL,
    TransferMessage,
};
use dropsite_transfers::{SenderResumeStore, TransferError};
use dropsite_transport::{ConnectionTicket, IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::resume_attempt::frame;
use crate::transfer_io::ControlFrameReader;
use crate::trust_gate::TrustRequirement;
use crate::wire::{
    VerifiedPeerSession, connect_ticket_with_timeout, open_bi_with_timeout,
    run_identity_handshake_with_policy_timeout, write_cbor_frame_with_timeout,
    write_stream_kind_with_timeout,
};

/// Receiver: ask the original sender at `ticket` to retry `id`.
pub(crate) async fn request_retry(
    shared: &Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    id: FileResumeId,
) -> Result<(), CoreError> {
    let record = shared
        .retained_resumes
        .lock()
        .await
        .values()
        .find(|claim| claim.record.commitment.id == id)
        .map(|claim| claim.record.clone())
        .ok_or_else(|| TransferError::Io("no retained transfer with that ID".into()))?;
    let config = &shared.config;
    let _connection = shared.budgets.try_acquire_connection()?;
    let conn =
        connect_ticket_with_timeout(&shared.endpoint, &ticket, config.connect_timeout).await?;
    let verified = run_identity_handshake_with_policy_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
        config.handshake_policy(),
        config.handshake_timeout,
    )
    .await?;
    let peer = verified.remote_cert.device_id;
    let need = TrustRequirement::Generation(record.peer_trust_generation);
    if !verified.supports_file_resume()
        || peer != record.commitment.sender
        || !crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix)
        || !shared.trust_decision(peer, need).await.trusted()
    {
        conn.close(6, b"resume-intent-denied");
        return Err(CoreError::LocalNotTrusted(peer));
    }
    let timeout = config.stream_setup_timeout;
    let exchange = async {
        let (mut send, recv) = open_bi_with_timeout(&conn, timeout).await?;
        write_stream_kind_with_timeout(&mut send, STREAM_KIND_TRANSFER_CONTROL, timeout).await?;
        let own_ticket = shared.snapshot_tx.borrow().connection_ticket.clone();
        let intent = frame(FileResumeMessage::Intent {
            id,
            ticket: own_ticket,
        });
        write_cbor_frame_with_timeout(
            &mut send,
            &TransferMessage::Resume(intent),
            MAX_CONTROL_FRAME_BYTES,
            timeout,
        )
        .await?;
        let mut ctrl = ControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES);
        match ctrl.next_frame_with_timeout(timeout).await? {
            TransferMessage::Resume(FileResumeFrame {
                message: FileResumeMessage::IntentAccepted { id: accepted },
                ..
            }) if accepted == id => Ok(()),
            _ => Err(CoreError::Protocol(ProtocolError::Violation(
                "retry intent declined".into(),
            ))),
        }
    };
    let result = exchange.await;
    conn.close(0, b"resume-intent-done");
    result
}

/// Sender: validate an intent against local durable state and start, or
/// coalesce into, the ordinary sender retry. The intent grants nothing.
pub(crate) async fn receive_intent(
    shared: Arc<RuntimeShared>,
    verified: VerifiedPeerSession,
    intent: FileResumeFrame,
    mut send: IrohSendStream,
    _recv: IrohRecvStream,
) -> Result<(), CoreError> {
    let FileResumeMessage::Intent { id, ticket } = intent.message else {
        return Err(ProtocolError::Violation("expected retry intent".into()).into());
    };
    let peer = verified.remote_cert.device_id;
    let profile = shared
        .config
        .resume_state_dir
        .clone()
        .ok_or_else(|| TransferError::Io("resume profile directory unavailable".into()))?;
    let record = tokio::task::spawn_blocking(move || SenderResumeStore::open(&profile)?.read(id))
        .await
        .map_err(|error| TransferError::Io(format!("resume intent worker failed: {error}")))??
        .ok_or_else(|| ProtocolError::Violation("resume record unavailable".into()))?;
    let need = TrustRequirement::Generation(record.receiver_trust_generation);
    if record.commitment.sender != shared.identity.device_id()
        || record.commitment.receiver != peer
        || !crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix)
        || !shared.trust_decision(peer, need).await.trusted()
    {
        return Err(CoreError::LocalNotTrusted(peer));
    }
    let ticket = ConnectionTicket::decode_string(&ticket)?;
    let accepted = frame(FileResumeMessage::IntentAccepted { id });
    write_cbor_frame_with_timeout(
        &mut send,
        &TransferMessage::Resume(accepted),
        MAX_CONTROL_FRAME_BYTES,
        shared.config.stream_setup_timeout,
    )
    .await?;
    let _ = send.finish();
    tokio::spawn(async move {
        // An attempt already in flight for `id` absorbs this request.
        if let Err(error) = crate::resume_retry_send::send_retry(shared, ticket, id).await {
            tracing::debug!(error = %error, "intent-triggered retry ended before an attempt");
        }
    });
    Ok(())
}
