use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::file_resume::FileResumeId;
use dropsite_protocol::file_resume_wire::{
    FileResumeMessage, FileResumeNegotiation, ResumeWireActor,
};
use dropsite_protocol::{
    HandshakeRole, MAX_CONTROL_FRAME_BYTES, MAX_TRANSFER_DATA_HEADER_BYTES, PROTOCOL_VERSION_V1,
    ProtocolError, STREAM_KIND_TRANSFER_CONTROL, STREAM_KIND_TRANSFER_DATA, SenderTransferFsm,
    TransferDataHeader, TransferId, TransferMessage,
};
use dropsite_transfers::{
    BlockingIoTracker, DiskBackedOutboard, PinnedSourceFile, SENDER_PREP_BUFFER_BYTES,
    SENDER_STREAM_BUFFER_BYTES, SenderResumeRecord, SenderResumeStore, TransferError,
    expected_outboard_bytes, same_filesystem, stream_send_resume_verified,
};
use dropsite_transport::ConnectionTicket;
use rand::{RngCore, rngs::OsRng};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::resume_attempt::{attempt_view, frame};
use crate::transfer_inbound_active::finalize_transfer_record;
use crate::transfer_io::{
    ControlFrameReader, IrohTransferSink, open_uni_with_timeout, publish_transfer_state,
};
use crate::transfer_outbound_active::await_sender_complete;
use crate::transfer_state::{TransferDirection, TransferKind, TransferState};
use crate::trust_gate::TrustRequirement;
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, run_identity_handshake_with_policy_timeout,
    write_cbor_frame_with_timeout, write_stream_kind_with_timeout,
};

pub(crate) async fn send_retry(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    id: FileResumeId,
) -> Result<TransferState, CoreError> {
    let config = &shared.config;
    let policy = config.handshake_policy();
    if !policy.advertise_file_resume {
        return Err(ProtocolError::Violation("file resume unavailable".into()).into());
    }
    let Some(_in_flight) = crate::resume_commands::SenderRetryGuard::claim(&shared, id) else {
        return Err(
            TransferError::Io("a retry for this transfer is already in progress".into()).into(),
        );
    };
    let profile = config
        .resume_state_dir
        .clone()
        .ok_or_else(|| TransferError::Io("resume profile directory unavailable".into()))?;
    let (store, record) = tokio::task::spawn_blocking(move || {
        let store = SenderResumeStore::open(&profile)?;
        let record = store
            .read(id)?
            .ok_or_else(|| TransferError::Io("sender resume record unavailable".into()))?;
        Ok::<_, TransferError>((store, record))
    })
    .await
    .map_err(worker_error)??;
    if record.commitment.sender != shared.identity.device_id()
        || !crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix)
    {
        return Err(ProtocolError::Violation("sender resume record is ineligible".into()).into());
    }

    let _connection = shared.budgets.try_acquire_connection()?;
    let _active = shared.budgets.try_acquire_active_transfer()?;
    let conn =
        connect_ticket_with_timeout(&shared.endpoint, &ticket, config.connect_timeout).await?;
    let verified = run_identity_handshake_with_policy_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
        policy,
        config.handshake_timeout,
    )
    .await?;
    let peer = verified.remote_cert.device_id;
    let need = TrustRequirement::Generation(record.receiver_trust_generation);
    if !verified.supports_file_resume()
        || peer != record.commitment.receiver
        || !crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix)
        || !shared.trust_decision(peer, need).await.trusted()
    {
        return Err(CoreError::LocalNotTrusted(peer));
    }
    let mut attempt = [0; 16];
    OsRng.fill_bytes(&mut attempt);
    let attempt = TransferId(attempt);
    let (key, mut view) = attempt_view(
        &shared,
        &verified,
        attempt,
        &record.commitment,
        TransferDirection::Outbound,
    );
    let mut cancel = {
        let decision = shared.trust_decision(peer, need).await;
        let mut registry = shared.transfer_registry.lock().await;
        let cancel = registry.register_outbound_early(view.local_id, TransferKind::SingleFile);
        if registry
            .attach_outbound_wire_if_trusted(view.local_id, key, || decision.trusted())
            .is_err()
        {
            registry.unregister(view.local_id);
            return Err(CoreError::LocalNotTrusted(peer));
        }
        registry.bind_resume_generation(view.local_id, record.receiver_trust_generation);
        cancel
    };
    publish_transfer_state(&shared, &mut view, TransferState::Preparing).await;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let tracker = BlockingIoTracker::new();
    let wire_bytes = Arc::new(AtomicU64::new(0));
    let timeout = config.stream_setup_timeout;

    let mut preparation = tokio::task::spawn_blocking({
        let shared = shared.clone();
        let record = record.clone();
        let cancel_flag = cancel_flag.clone();
        move || prepare_source(&shared, &record, &cancel_flag)
    });
    let prepared = tokio::select! {
        biased;
        _ = cancel.changed() => {
            cancel_flag.store(true, Ordering::SeqCst);
            let _ = preparation.await;
            Err(TransferError::Cancelled)
        }
        result = &mut preparation => result.map_err(worker_error).and_then(|result| result),
    };
    let result = {
        let play = async {
            let (source, outboard) = prepared?;
            if !authorized(&shared, view.local_id, peer, &record).await {
                return Err(CoreError::LocalNotTrusted(peer));
            }
            let (mut send, recv) = open_bi_with_timeout(&conn, timeout).await?;
            write_stream_kind_with_timeout(&mut send, STREAM_KIND_TRANSFER_CONTROL, timeout)
                .await?;
            let mut ctrl = ControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES);
            let mut negotiation =
                FileResumeNegotiation::retry(&record.commitment, &verified.h_id, attempt);
            let retry = frame(FileResumeMessage::Retry { id, attempt });
            negotiation.observe(ResumeWireActor::Sender, &retry)?;
            write_cbor_frame_with_timeout(
                &mut send,
                &TransferMessage::Resume(retry),
                MAX_CONTROL_FRAME_BYTES,
                timeout,
            )
            .await?;
            // A receiver that cancels before answering ends eligibility.
            let request = match ctrl.next_frame_with_timeout(timeout).await? {
                TransferMessage::Resume(request) => request,
                other => {
                    return Err(crate::resume_attempt::streaming_control_error(
                        Ok(other),
                        attempt,
                    ));
                }
            };
            negotiation.observe(ResumeWireActor::Receiver, &request)?;
            let FileResumeMessage::Missing {
                binding, ranges, ..
            } = request.message
            else {
                return Err(ProtocolError::Violation("expected resume ranges".into()).into());
            };
            if !authorized(&shared, view.local_id, peer, &record).await {
                return Err(CoreError::LocalNotTrusted(peer));
            }
            let start = frame(FileResumeMessage::Start {
                id,
                attempt,
                binding,
            });
            negotiation.observe(ResumeWireActor::Sender, &start)?;
            write_cbor_frame_with_timeout(
                &mut send,
                &TransferMessage::Resume(start),
                MAX_CONTROL_FRAME_BYTES,
                timeout,
            )
            .await?;
            let mut data = open_uni_with_timeout(&conn, timeout).await?;
            write_stream_kind_with_timeout(&mut data, STREAM_KIND_TRANSFER_DATA, timeout).await?;
            write_cbor_frame_with_timeout(
                &mut data,
                &TransferDataHeader {
                    version: PROTOCOL_VERSION_V1,
                    transfer_id: attempt,
                },
                MAX_TRANSFER_DATA_HEADER_BYTES,
                timeout,
            )
            .await?;
            publish_transfer_state(&shared, &mut view, TransferState::Streaming).await;
            let mut sink = IrohTransferSink(&mut data);
            let transmit = stream_send_resume_verified(
                &source,
                &record.source_path,
                outboard,
                &record.commitment,
                &ranges,
                &mut sink,
                cancel_flag.clone(),
                wire_bytes.clone(),
                shared.budgets.try_acquire_open_file()?,
                shared
                    .budgets
                    .try_reserve_buffer_bytes(SENDER_STREAM_BUFFER_BYTES)?,
                tracker.clone(),
            );
            tokio::select! {
                biased;
                result = transmit => result?,
                result = ctrl.next_frame() =>
                    return Err(crate::resume_attempt::streaming_control_error(result, attempt)),
            }
            Ok::<_, CoreError>((
                SenderTransferFsm::from_resume_start(&negotiation)?,
                send,
                ctrl,
            ))
        };
        tokio::select! {
            biased;
            _ = cancel.changed() => Err(TransferError::Cancelled.into()),
            error = crate::resume_attempt::idle_deadline(&wire_bytes, config.transfer_idle_timeout) => Err(error),
            result = play => result,
        }
    };
    cancel_flag.store(result.is_err(), Ordering::SeqCst);
    tracker.wait_idle().await;
    view.resume_stream_bytes = Some(wire_bytes.load(Ordering::Relaxed));
    let state = match result {
        Ok((mut fsm, mut send, mut ctrl)) => {
            await_sender_complete(
                &shared,
                &mut fsm,
                &mut view,
                attempt,
                &mut send,
                &mut ctrl,
                &mut cancel,
            )
            .await
        }
        Err(CoreError::Transfer(TransferError::Cancelled)) => TransferState::Cancelled {
            reason: format!("{:?}", *cancel.borrow()),
        },
        Err(error) => TransferState::Failed {
            reason: error.to_string(),
        },
    };
    if crate::resume_commands::ends_sender_eligibility(&state) {
        match tokio::task::spawn_blocking(move || store.remove(id)).await {
            Ok(Ok(())) => {}
            _ => tracing::warn!("could not remove terminal sender resume record"),
        }
    }
    finalize_transfer_record(&shared, view, state.clone()).await;
    conn.close(0, b"resume-attempt-ended");
    crate::resume_commands::publish_resumable(&shared).await;
    Ok(state)
}

fn worker_error(error: tokio::task::JoinError) -> TransferError {
    TransferError::Io(format!("resume worker failed: {error}"))
}

fn prepare_source(
    shared: &RuntimeShared,
    record: &SenderResumeRecord,
    cancel: &AtomicBool,
) -> Result<(PinnedSourceFile, DiskBackedOutboard), TransferError> {
    let budgets = &shared.budgets;
    let source = PinnedSourceFile::open(&record.source_path, budgets.try_acquire_open_file()?)?;
    if source.total_bytes() != record.commitment.total_bytes {
        return Err(TransferError::SourceMutated(
            "resume source length changed".into(),
        ));
    }
    let bytes = expected_outboard_bytes(source.total_bytes());
    let outboard_space = if bytes == 0 {
        None
    } else {
        let temp = std::env::temp_dir();
        Some(
            budgets.try_reserve_outboard_with_space_and_inodes(
                bytes,
                shared.free_space.available_bytes(&temp)?,
                shared.free_space.available_inodes(&temp),
                shared
                    .config
                    .receive_dir
                    .as_deref()
                    .is_some_and(|dir| same_filesystem(dir, &temp)),
            )?,
        )
    };
    let outboard = DiskBackedOutboard::build(
        &source,
        &record.source_path,
        cancel,
        &AtomicU64::new(0),
        outboard_space,
        budgets.try_acquire_open_file()?,
        budgets.try_acquire_open_file()?,
        budgets.try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)?,
        budgets.try_acquire_hash_worker()?,
    )?;
    if outboard.root() != record.commitment.bao_root {
        return Err(TransferError::SourceMutated(
            "resume source contents changed".into(),
        ));
    }
    Ok((source, outboard))
}

/// The attempt is still registered, uncancelled, within its eligibility period,
/// and bound to the receiver's original trust generation.
async fn authorized(
    shared: &RuntimeShared,
    local_id: u64,
    peer: dropsite_identity::DeviceId,
    record: &SenderResumeRecord,
) -> bool {
    crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix)
        && shared
            .check_transfer_authorized(local_id, peer)
            .await
            .is_ok()
}
