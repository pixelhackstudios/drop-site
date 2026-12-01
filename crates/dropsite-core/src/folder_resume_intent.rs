use std::sync::Arc;

use dropsite_protocol::folder_resume::{FolderResumeFrame, FolderResumeId, FolderResumeMessage};
use dropsite_protocol::{
    FolderMessage, HandshakeRole, MAX_CONTROL_FRAME_BYTES, STREAM_KIND_FOLDER_CONTROL, TransferId,
};
use dropsite_transfers::{SenderResumeStore, TransferError};
use dropsite_transport::ConnectionTicket;
use rand::{RngCore, rngs::OsRng};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::folder_io::{FolderControlFrameReader, FolderControlFrameWriter};
use crate::folder_resume_retry::invalid;
use crate::resume_recovery::within_expiry;
use crate::trust_gate::TrustRequirement;
use crate::wire::{
    VerifiedPeerSession, connect_ticket_with_timeout, open_bi_with_timeout,
    run_identity_handshake_with_policy_timeout, write_stream_kind_with_timeout,
};

pub(crate) async fn request(
    shared: &Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    id: FolderResumeId,
) -> Result<(), CoreError> {
    let record = shared
        .retained_folder_resumes
        .lock()
        .await
        .values()
        .find(|claim| claim.record.commitment.id == id)
        .map(|claim| claim.record.clone())
        .ok_or_else(|| invalid("retained folder unavailable"))?;
    let config = &shared.config;
    let _connection = shared.budgets.try_acquire_connection()?;
    let conn =
        connect_ticket_with_timeout(&shared.endpoint, &ticket, config.connect_timeout).await?;
    let peer = run_identity_handshake_with_policy_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
        config.handshake_policy(),
        config.handshake_timeout,
    )
    .await?;
    let remote = peer.remote_cert.device_id;
    let result = async {
        if !peer.supports_folder_resume()
            || remote != record.commitment.sender
            || !within_expiry(config, record.accepted_at_unix)
            || !shared
                .trust_decision(
                    remote,
                    TrustRequirement::Generation(record.peer_trust_generation),
                )
                .await
                .trusted()
        {
            return Err(CoreError::LocalNotTrusted(remote));
        }
        let timeout = config.stream_setup_timeout;
        let (mut send, recv) = open_bi_with_timeout(&conn, timeout).await?;
        write_stream_kind_with_timeout(&mut send, STREAM_KIND_FOLDER_CONTROL, timeout).await?;
        let mut send = FolderControlFrameWriter::new(send, MAX_CONTROL_FRAME_BYTES);
        let mut recv =
            FolderControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES, shared.budgets.clone());
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let nonce = TransferId(nonce);
        let ticket = shared.snapshot_tx.borrow().connection_ticket.clone();
        let intent = FolderResumeFrame::new(nonce, FolderResumeMessage::Intent { id, ticket });
        intent.validate_bounds()?;
        send.write_cbor(&FolderMessage::Resume(intent), timeout)
            .await?;
        let response = recv.next_frame_with_timeout(timeout).await?;
        match response.msg {
            FolderMessage::Resume(frame)
                if frame.transfer_id == nonce
                    && frame.message == FolderResumeMessage::IntentAccepted { id } =>
            {
                frame.validate_bounds()?;
                Ok(())
            }
            _ => Err(invalid("folder retry intent declined")),
        }
    }
    .await;
    conn.close(0, b"folder-resume-intent-done");
    result
}

pub(crate) async fn receive(
    shared: Arc<RuntimeShared>,
    peer: VerifiedPeerSession,
    frame: FolderResumeFrame,
    mut send: FolderControlFrameWriter,
) -> Result<(), CoreError> {
    frame.validate_bounds()?;
    let FolderResumeMessage::Intent { id, ticket } = frame.message else {
        return Err(invalid("expected folder retry intent"));
    };
    let profile = shared
        .config
        .resume_state_dir
        .clone()
        .ok_or_else(|| invalid("folder resume profile unavailable"))?;
    let remote = peer.remote_cert.device_id;
    let record =
        tokio::task::spawn_blocking(move || SenderResumeStore::open(&profile)?.read_folder(id))
            .await
            .map_err(|error| TransferError::Io(format!("folder intent worker failed: {error}")))??
            .ok_or_else(|| invalid("folder resume record unavailable"))?;
    if record.commitment.sender != shared.identity.device_id()
        || record.commitment.receiver != remote
        || !within_expiry(&shared.config, record.accepted_at_unix)
        || !shared
            .trust_decision(
                remote,
                TrustRequirement::Generation(record.receiver_trust_generation),
            )
            .await
            .trusted()
    {
        return Err(CoreError::LocalNotTrusted(remote));
    }
    let ticket = ConnectionTicket::decode_string(&ticket)?;
    let accepted = FolderResumeFrame::new(
        frame.transfer_id,
        FolderResumeMessage::IntentAccepted { id },
    );
    send.write_terminal_and_finish(
        &FolderMessage::Resume(accepted),
        shared.config.stream_setup_timeout,
    )
    .await;
    crate::folder_resume_commands::spawn_retry(shared, ticket, id);
    Ok(())
}
