use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dropsite_protocol::folder_resume::{
    FolderResumeCommitment, FolderResumeFrame, FolderResumeMessage,
};
use dropsite_protocol::{ProtocolError, ReceiverFolderFsm, TransferCancelReason, TransferId};
use dropsite_transfers::{
    RetainedFolderResumeClaim, StreamAdmissionPermit, TransferError, load_folder_resume_receiver,
};
use tokio::sync::watch;

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::folder_io::{FolderControlFrameReader, FolderControlFrameWriter, send_folder_cancel};
use crate::folder_resume_initial::{
    InitialFolderResumeIo, discard_resume_on_terminal, preparation_timeout,
};
use crate::folder_resume_repair::{self as repair, RepairProgress};
use crate::folder_resume_retained::InitialFolderResumeOwnership;
use crate::folder_stream_recv::release_stage;
use crate::folder_stream_recv_fin::{VerifiedFolder, run_folder_receiver_finalize};
use crate::resume_recovery::within_expiry;
use crate::transfer_inbound_active::finalize_transfer_record;
use crate::transfer_io::publish_transfer_state;
use crate::transfer_registry::IncomingDataStream;
use crate::transfer_state::{
    TransferDirection, TransferKind, TransferState, TransferView, WireTransferKey,
};
use crate::trust_gate::TrustRequirement;
use crate::wire::VerifiedPeerSession;

pub(crate) async fn receive(
    shared: Arc<RuntimeShared>,
    peer: VerifiedPeerSession,
    frame: FolderResumeFrame,
    mut send: FolderControlFrameWriter,
    mut recv: FolderControlFrameReader,
    admission: StreamAdmissionPermit,
) -> Result<(), CoreError> {
    if matches!(&frame.message, FolderResumeMessage::Intent { .. }) {
        return crate::folder_resume_intent::receive(shared, peer, frame, send).await;
    }
    let FolderResumeMessage::Reconcile { id, .. } = frame.message else {
        return Err(invalid("expected folder resume reconciliation"));
    };
    let _active = shared.budgets.try_acquire_active_transfer()?;
    let root = shared
        .get_or_open_receive_root()
        .await?
        .ok_or_else(|| TransferError::Io("receive root unavailable".into()))?;
    let remote = peer.remote_cert.device_id;
    let tid = frame.transfer_id;
    let (key, mut view, claim, mut cancel, rendezvous) = {
        let mut owned = shared.retained_folder_resumes.lock().await;
        let Some((stage_key, claim)) = owned.iter().find(|(_, claim)| {
            claim.record.commitment.id == id
                && claim.record.commitment.sender == remote
                && claim.record.commitment.receiver == shared.identity.device_id()
        }) else {
            drop(owned);
            send_folder_cancel(
                &mut send,
                tid,
                TransferCancelReason::StorageError,
                shared.config.stream_setup_timeout,
            )
            .await;
            return Ok(());
        };
        frame.verify_reconcile(&claim.record.commitment, &peer.h_id)?;
        let generation = claim.record.peer_trust_generation;
        #[cfg(test)]
        if let Some(hook) = &shared.config.before_folder_retry_receiver_decision {
            hook();
        }
        let decision = shared
            .trust_decision(remote, TrustRequirement::Generation(generation))
            .await;
        let eligible =
            within_expiry(&shared.config, claim.record.accepted_at_unix) && decision.trusted();
        #[cfg(test)]
        if let Some(hook) = &shared.config.before_folder_retry_receiver_registration {
            hook();
        }
        if !eligible {
            drop(decision);
            drop(owned);
            send_folder_cancel(
                &mut send,
                tid,
                TransferCancelReason::TrustRevoked,
                shared.config.stream_setup_timeout,
            )
            .await;
            return Ok(());
        }
        let (key, view) = attempt_view(
            &shared,
            &peer,
            tid,
            &claim.record.commitment,
            TransferDirection::Inbound,
        );
        let mut registry = shared.transfer_registry.lock().await;
        let cancel = registry
            .register_inbound_if_trusted(key, TransferKind::Folder, view.local_id, None, || {
                eligible
            })
            .map_err(|_| invalid("folder retry activation denied"))?;
        registry.bind_resume_generation(view.local_id, generation);
        drop(decision);
        let rendezvous = registry.register_data_rendezvous(key, TransferKind::Folder);
        let stage_key = stage_key.clone();
        let claim = owned.remove(&stage_key).expect("matched retained folder");
        (key, view, claim, cancel, rendezvous)
    };
    drop(admission);
    crate::resume_commands::publish_resumable(&shared).await;
    publish_transfer_state(&shared, &mut view, TransferState::Preparing).await;
    let RetainedFolderResumeClaim {
        record,
        staged,
        storage,
    } = claim;
    let record = Arc::new(record);
    let staged = Arc::new(staged);
    let progress = RepairProgress::new();
    let mut io = InitialFolderResumeIo {
        shared: &shared,
        key,
        send: &mut send,
        recv: &mut recv,
        cancel: &mut cancel,
    };
    let mut observe_cancel = io.cancel.clone();
    let state = {
        let prepare_and_repair = async {
            let token = progress.tracker.begin();
            let (stored, manifest, catalog) = repair::blocking(tokio::task::spawn_blocking({
                let staged = staged.clone();
                let budgets = shared.budgets.clone();
                let cancel = progress.cancellation.clone();
                move || {
                    let _token = token;
                    load_folder_resume_receiver(&staged, &budgets, &cancel)
                }
            }))
            .await?;
            if stored != *record {
                return Err(io.abort(TransferCancelReason::IntegrityFailed).await);
            }
            let manifest = Arc::new(manifest);
            io.check_trust(&view).await?;
            let ack = record
                .commitment
                .committed_frame(&peer.h_id, tid)
                .map_err(|error| repair::state(error.into()))?;
            io.write(ack.message).await?;
            let mut stream = repair::receive_until_terminal(&mut io, async {
                match tokio::time::timeout(shared.config.stream_setup_timeout, rendezvous).await {
                    Ok(Ok(IncomingDataStream::Folder { stream, .. })) => Ok(stream),
                    _ => Err(failed("folder retry data stream unavailable")),
                }
            })
            .await?;
            let durability = repair::receive(
                &mut io,
                &mut stream,
                staged.clone(),
                record.clone(),
                manifest.clone(),
                catalog,
                &progress,
            )
            .await?;
            Ok((manifest, durability))
        };
        tokio::pin!(prepare_and_repair);
        tokio::select! {
            biased;
            _ = observe_cancel.changed() => Err(cancelled(&observe_cancel)),
            result = &mut prepare_and_repair => result,
            () = idle(&progress, preparation_timeout(&record.commitment.offer)) =>
                Err(failed("folder retry receive idle deadline")),
        }
    };
    progress.stop().await;
    view.resume_payload_bytes = Some(progress.bytes.load(Ordering::Relaxed));
    view.resume_stream_bytes = Some(progress.stream_bytes.load(Ordering::Relaxed));
    let terminal = match state {
        Ok((manifest, durability)) => {
            let mut fsm = ReceiverFolderFsm::from_reconciled_offer(
                peer.h_id,
                record.commitment.offer.clone(),
                tid,
            )
            .expect("validated durable folder offer");
            let staged = Arc::try_unwrap(staged).ok().expect("joined folder workers");
            let terminal = run_folder_receiver_finalize(
                &shared,
                root.clone(),
                staged,
                manifest,
                VerifiedFolder {
                    tree_root: record.commitment.tree_root,
                    files_durability: durability,
                    file_roots: None,
                },
                &mut fsm,
                &mut view,
                tid,
                &mut send,
                &mut recv,
                &mut cancel,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
            )
            .await;
            crate::folder_resume_retained::settle_after_finalize(
                &shared,
                root,
                InitialFolderResumeOwnership { record, storage },
                terminal,
            )
            .await
        }
        Err(state) => {
            send_failure(&mut send, tid, &state, shared.config.stream_setup_timeout).await;
            let discard = discard_resume_on_terminal(&state);
            release_stage(
                &shared,
                root,
                staged,
                Some(InitialFolderResumeOwnership { record, storage }),
                discard,
            )
            .await;
            state
        }
    };
    finalize_transfer_record(&shared, view, terminal).await;
    Ok(())
}

pub(crate) fn attempt_view(
    shared: &RuntimeShared,
    peer: &VerifiedPeerSession,
    tid: TransferId,
    record: &FolderResumeCommitment,
    direction: TransferDirection,
) -> (WireTransferKey, TransferView) {
    let key = WireTransferKey {
        peer_device_id: peer.remote_cert.device_id,
        session_h_id: peer.h_id,
        transfer_id: tid,
    };
    let offer = &record.offer;
    let view = TransferView {
        local_id: shared
            .next_transfer_local_id
            .fetch_add(1, Ordering::Relaxed),
        transfer_id_hex: tid.to_hex(),
        kind: TransferKind::Folder,
        direction,
        peer_device_id: key.peer_device_id,
        peer_label: peer.remote_cert.device_label.clone(),
        file_name: offer.root_name.clone(),
        total_bytes: offer.total_bytes,
        file_count: Some(offer.file_count),
        dir_count: Some(offer.dir_count),
        manifest_bytes: Some(offer.manifest_bytes),
        manifest_bytes_transferred: 0,
        dirs_staged: offer.dir_count,
        prep_entry_index: None,
        bytes_prepared: 0,
        bytes_transferred: 0,
        resume_payload_bytes: None,
        resume_stream_bytes: None,
        resume_id_hex: Some(hex::encode(record.id.0)),
        resume_fallback: None,
        entries_audited: 0,
        dirs_synced: 0,
        state: TransferState::Preparing,
        bao_root_hex: Some(hex::encode(record.tree_root)),
        durability: None,
    };
    (key, view)
}

pub(crate) fn invalid(message: &str) -> CoreError {
    ProtocolError::Violation(message.into()).into()
}

pub(crate) fn failed(reason: &str) -> TransferState {
    TransferState::Failed {
        reason: reason.into(),
    }
}

pub(crate) fn cancelled(cancel: &watch::Receiver<Option<TransferCancelReason>>) -> TransferState {
    match *cancel.borrow() {
        Some(reason) => TransferState::Cancelled {
            reason: format!("{reason:?}"),
        },
        None => failed("folder retry stopped"),
    }
}

pub(crate) async fn idle(progress: &RepairProgress, timeout: Duration) {
    let combined = AtomicU64::new(0);
    let sample = async {
        loop {
            let value = progress
                .activity
                .load(Ordering::Relaxed)
                .wrapping_add(progress.bytes.load(Ordering::Relaxed));
            combined.store(value, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        _ = sample => {}
        _ = crate::resume_attempt::idle_deadline(&combined, timeout) => {}
    }
}

pub(crate) async fn send_failure(
    send: &mut FolderControlFrameWriter,
    tid: TransferId,
    state: &TransferState,
    timeout: Duration,
) {
    if let TransferState::Cancelled { reason } = state {
        let reasons = [
            TransferCancelReason::UserCancelled,
            TransferCancelReason::TrustRevoked,
            TransferCancelReason::ProtocolError,
            TransferCancelReason::IntegrityFailed,
            TransferCancelReason::SourceMutated,
        ];
        if let Some(reason) = reasons
            .into_iter()
            .find(|value| format!("{value:?}") == *reason)
        {
            send_folder_cancel(send, tid, reason, timeout).await;
        }
    }
}
