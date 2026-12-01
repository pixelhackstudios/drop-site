use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::folder_resume::FolderResumeId;
use dropsite_protocol::{
    HandshakeRole, MAX_CONTROL_FRAME_BYTES, STREAM_KIND_FOLDER_CONTROL, STREAM_KIND_FOLDER_DATA,
    SenderFolderFsm, TransferId,
};
use dropsite_transfers::{SenderResumeStore, TransferError, write_folder_resume_data_header};
use dropsite_transport::ConnectionTicket;
use rand::{RngCore, rngs::OsRng};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::folder_io::{FolderControlFrameReader, FolderControlFrameWriter};
use crate::folder_outbound_active::await_folder_sender_complete;
use crate::folder_resume_initial::{
    InitialFolderResumeIo, discard_resume_on_terminal, preparation_timeout, remove_sender_record,
};
use crate::folder_resume_repair::{self as repair, RepairProgress};
use crate::folder_resume_retry::{attempt_view, cancelled, failed, idle, invalid, send_failure};
use crate::resume_commands::SenderRetryGuard;
use crate::resume_recovery::within_expiry;
use crate::transfer_inbound_active::finalize_transfer_record;
use crate::transfer_io::{IrohTransferSink, open_uni_with_timeout, publish_transfer_state};
use crate::transfer_state::{TransferDirection, TransferKind, TransferState};
use crate::trust_gate::TrustRequirement;
use crate::wire::{
    connect_ticket_with_timeout, open_bi_with_timeout, run_identity_handshake_with_policy_timeout,
    write_stream_kind_with_timeout,
};

pub(crate) async fn send(
    shared: Arc<RuntimeShared>,
    ticket: ConnectionTicket,
    id: FolderResumeId,
) -> Result<TransferState, CoreError> {
    let config = &shared.config;
    let policy = config.handshake_policy();
    if !policy.advertise_folder_resume {
        return Err(invalid("folder resume unavailable"));
    }
    let _guard = SenderRetryGuard::claim_folder(&shared, id)
        .ok_or_else(|| invalid("folder retry already in progress"))?;
    let profile = config
        .resume_state_dir
        .clone()
        .ok_or_else(|| TransferError::Io("resume profile unavailable".into()))?;
    let (store, record) = tokio::task::spawn_blocking(move || {
        let store = Arc::new(SenderResumeStore::open(&profile)?);
        let record = store
            .read_folder(id)?
            .ok_or_else(|| TransferError::Io("folder sender record unavailable".into()))?;
        Ok::<_, TransferError>((store, record))
    })
    .await
    .map_err(|e| TransferError::Io(format!("folder sender record worker failed: {e}")))??;
    let record = Arc::new(record);
    let commitment = &record.commitment;
    if commitment.sender != shared.identity.device_id() {
        return Err(invalid("wrong local folder sender identity"));
    }
    let _connection = shared.budgets.try_acquire_connection()?;
    let _active = shared.budgets.try_acquire_active_transfer()?;
    let conn =
        connect_ticket_with_timeout(&shared.endpoint, &ticket, config.connect_timeout).await?;
    let peer = run_identity_handshake_with_policy_timeout(
        &conn,
        shared.endpoint.local_principal(),
        &shared.identity,
        HandshakeRole::Initiator,
        policy,
        config.handshake_timeout,
    )
    .await?;
    let remote = peer.remote_cert.device_id;
    let generation = record.receiver_trust_generation;
    if !peer.supports_folder_resume() || remote != commitment.receiver {
        return Err(invalid(
            "wrong receiver or folder resume capability unavailable",
        ));
    }
    if !within_expiry(config, record.accepted_at_unix) {
        remove_sender_record((store, id)).await;
        crate::resume_commands::publish_resumable(&shared).await;
        return Err(CoreError::LocalNotTrusted(remote));
    }
    let mut random = [0_u8; 16];
    OsRng.fill_bytes(&mut random);
    let tid = TransferId(random);
    let (key, mut view) =
        attempt_view(&shared, &peer, tid, commitment, TransferDirection::Outbound);
    let admitted = {
        let decision = shared
            .trust_decision(remote, TrustRequirement::Generation(generation))
            .await;
        let mut registry = shared.transfer_registry.lock().await;
        let cancel = registry.register_outbound_early(view.local_id, TransferKind::Folder);
        if registry
            .attach_outbound_wire_if_trusted(view.local_id, key, || decision.trusted())
            .is_err()
        {
            registry.unregister(view.local_id);
            None
        } else {
            registry.bind_resume_generation(view.local_id, generation);
            Some(cancel)
        }
    };
    let Some(mut cancel) = admitted else {
        remove_sender_record((store, id)).await;
        crate::resume_commands::publish_resumable(&shared).await;
        return Err(CoreError::LocalNotTrusted(remote));
    };
    #[cfg(test)]
    if let Some(hook) = &shared.config.after_folder_retry_sender_admission {
        hook();
    }
    publish_transfer_state(&shared, &mut view, TransferState::Preparing).await;
    let progress = RepairProgress::new();
    let timeout = config.stream_setup_timeout;
    let wait = preparation_timeout(&commitment.offer);
    let (mut send, mut recv) = match async {
        let (mut send, recv) = open_bi_with_timeout(&conn, timeout).await?;
        write_stream_kind_with_timeout(&mut send, STREAM_KIND_FOLDER_CONTROL, timeout).await?;
        Ok::<_, CoreError>((
            FolderControlFrameWriter::new(send, MAX_CONTROL_FRAME_BYTES),
            FolderControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES, shared.budgets.clone()),
        ))
    }
    .await
    {
        Ok(streams) => streams,
        Err(error) => {
            let state = failed(&error.to_string());
            finalize_transfer_record(&shared, view, state.clone()).await;
            return Ok(state);
        }
    };
    let mut io = InitialFolderResumeIo {
        shared: &shared,
        key,
        send: &mut send,
        recv: &mut recv,
        cancel: &mut cancel,
    };
    let mut observe_cancel = io.cancel.clone();
    let state = {
        let play = async {
            let reconcile = commitment
                .reconcile_frame(&peer.h_id, tid)
                .map_err(|error| repair::state(error.into()))?;
            io.check_trust(&view).await?;
            io.write(reconcile.message).await?;
            let (ack, _) = io.read(wait).await?;
            ack.verify_committed(commitment, &peer.h_id, tid)
                .map_err(|error| repair::state(error.into()))?;
            // Deliver the rendezvous header before source revalidation, which may read the full tree.
            let mut data = open_uni_with_timeout(&conn, timeout)
                .await
                .map_err(core_state)?;
            write_stream_kind_with_timeout(&mut data, STREAM_KIND_FOLDER_DATA, timeout)
                .await
                .map_err(core_state)?;
            write_folder_resume_data_header(&mut IrohTransferSink(&mut data), tid)
                .await
                .map_err(repair::state)?;
            let token = progress.tracker.begin();
            let (plan, catalog) = repair::blocking(tokio::task::spawn_blocking({
                let shared = shared.clone();
                let record = record.clone();
                let cancel = progress.cancellation.clone();
                move || {
                    let _token = token;
                    record.reopen_source(
                        &shared.budgets,
                        shared.free_space.as_ref(),
                        shared.config.receive_dir.as_deref(),
                        &cancel,
                    )
                }
            }))
            .await?;
            io.check_trust(&view).await?;
            repair::send(
                &mut io,
                &mut data,
                id,
                &record,
                Arc::new(plan),
                catalog,
                &progress,
            )
            .await
        };
        tokio::pin!(play);
        tokio::select! {
            biased;
            _ = observe_cancel.changed() => Err(cancelled(&observe_cancel)),
            result = &mut play => result,
            () = idle(&progress, wait) => Err(failed("folder retry send idle deadline")),
        }
    };
    progress.stop().await;
    view.resume_payload_bytes = Some(progress.bytes.load(Ordering::Relaxed));
    view.resume_stream_bytes = Some(progress.stream_bytes.load(Ordering::Relaxed));
    let terminal = match state {
        Ok(()) => {
            let mut fsm =
                SenderFolderFsm::from_reconciled_offer(peer.h_id, commitment.offer.clone(), tid)
                    .expect("validated durable folder offer");
            await_folder_sender_complete(
                &shared,
                commitment.offer.dir_count,
                commitment.tree_root,
                &mut fsm,
                &mut view,
                tid,
                &mut send,
                &mut recv,
                &mut cancel,
            )
            .await
        }
        Err(state) => {
            send_failure(&mut send, tid, &state, timeout).await;
            state
        }
    };
    if discard_resume_on_terminal(&terminal) {
        remove_sender_record((store, id)).await;
    }
    finalize_transfer_record(&shared, view, terminal.clone()).await;
    crate::resume_commands::publish_resumable(&shared).await;
    Ok(terminal)
}

fn core_state(error: CoreError) -> TransferState {
    match error {
        CoreError::Protocol(error) => repair::state(TransferError::Protocol(error)),
        CoreError::Transfer(error) => repair::state(error),
        error => failed(&error.to_string()),
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn protocol_and_integrity_errors_end_resume_eligibility() {
        let errors = [
            CoreError::Protocol(dropsite_protocol::ProtocolError::Violation(
                "bad frame".into(),
            )),
            CoreError::Transfer(TransferError::IntegrityMismatch("bad payload".into())),
            CoreError::Transfer(TransferError::SourceMutated("changed".into())),
        ];
        for error in errors {
            assert!(discard_resume_on_terminal(&core_state(error)));
        }
    }
}
