use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::file_resume::file_resume_attempt_commitment;
use dropsite_protocol::file_resume_wire::{
    FileResumeFrame, FileResumeMessage, FileResumeNegotiation, ResumeWireActor,
};
use dropsite_protocol::{
    MAX_CONTROL_FRAME_BYTES, ProtocolError, ReceiverTransferFsm, TransferCancelReason,
    TransferMessage,
};
use dropsite_transfers::{
    BlockingIoTracker, StreamAdmissionPermit, TransferError, stream_recv_resume_verified,
    verify_single_file_resume_checkpoint,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::resume_attempt::{attempt_view, frame};
use crate::transfer_inbound_active::{finalize_transfer_record, send_transfer_cancel};
use crate::transfer_io::{ControlFrameReader, IrohTransferSource, publish_transfer_state};
use crate::transfer_registry::IncomingDataStream;
use crate::transfer_state::{TransferDirection, TransferKind, TransferState};
use crate::transfer_stream_recv_fin::{cleanup_staged_async, run_receiver_finalize};
use crate::trust_gate::TrustRequirement;
use crate::wire::{VerifiedPeerSession, write_cbor_frame_with_timeout};

pub(crate) async fn receive_retry(
    shared: Arc<RuntimeShared>,
    verified: VerifiedPeerSession,
    retry: FileResumeFrame,
    mut send: IrohSendStream,
    recv: IrohRecvStream,
    admission: StreamAdmissionPermit,
) -> Result<(), CoreError> {
    let FileResumeMessage::Retry { id, attempt } = retry.message else {
        return Err(ProtocolError::Violation("expected file retry".into()).into());
    };
    let peer = verified.remote_cert.device_id;
    let active_permit = shared.budgets.try_acquire_active_transfer()?;
    let root = shared
        .get_or_open_receive_root()
        .await?
        .ok_or_else(|| TransferError::Io("receive root unavailable".into()))?;
    let (key, claim) = {
        let mut owned = shared.retained_resumes.lock().await;
        let key = owned
            .iter()
            .find(|(_, claim)| {
                let record = &claim.record;
                record.commitment.id == id
                    && record.commitment.sender == peer
                    && record.commitment.receiver == shared.identity.device_id()
            })
            .map(|(key, _)| key.clone())
            .ok_or_else(|| ProtocolError::Violation("resume record unavailable".into()))?;
        let claim = owned.remove(&key).expect("located retained claim");
        // The slot moves from dormant to live under the same lock (D4).
        let slot = crate::resume_capacity::hold_activating(&shared, peer);
        (key, (claim, slot))
    };
    let (claim, _retention_slot) = claim;
    let record = claim.record.clone();
    let need = TrustRequirement::Generation(record.peer_trust_generation);
    let (wire_key, mut view) = attempt_view(
        &shared,
        &verified,
        attempt,
        &record.commitment,
        TransferDirection::Inbound,
    );
    let eligible = crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix);
    let registered = {
        let decision = shared.trust_decision(peer, need).await;
        let mut registry = shared.transfer_registry.lock().await;
        registry
            .register_inbound_if_trusted(
                wire_key,
                TransferKind::SingleFile,
                view.local_id,
                None,
                || eligible && decision.trusted(),
            )
            .inspect(|_| {
                registry.bind_resume_generation(view.local_id, record.peer_trust_generation)
            })
    };
    let Ok(mut cancel) = registered else {
        return_retained(&shared, root, key, claim).await;
        return Err(ProtocolError::Violation("resume activation denied".into()).into());
    };
    drop(admission);
    let mut ctrl = ControlFrameReader::new(recv, MAX_CONTROL_FRAME_BYTES);

    let budgets = shared.budgets.clone();
    #[cfg(test)]
    let activation_delay = shared.config.retry_activation_delay;
    let prep = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        std::thread::sleep(activation_delay);
        claim.into_active(&budgets).map(|claim| {
            let missing = verify_single_file_resume_checkpoint(
                &claim.staged.transfer_dir,
                &claim.record,
                &budgets,
            );
            (claim, missing)
        })
    })
    .await;
    let (mut active, missing) = match prep {
        Ok(Ok(active)) => active,
        failure => {
            if let Ok(Err(failure)) = failure {
                let (claim, error) = *failure;
                tracing::debug!(error = %error, "retained resume activation failed");
                return_retained(&shared, root, key, claim).await;
            }
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Failed {
                    reason: "resume stage could not be opened".into(),
                },
            )
            .await;
            return Ok(());
        }
    };
    let timeout = shared.config.stream_setup_timeout;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(AtomicU64::new(0));
    let tracker = BlockingIoTracker::new();
    let attempt_result = {
        let play = async {
            let ranges = missing?;
            let mut negotiation =
                FileResumeNegotiation::retry(&record.commitment, &verified.h_id, attempt);
            negotiation.observe(ResumeWireActor::Sender, &retry)?;
            let binding = file_resume_attempt_commitment(
                &verified.h_id,
                attempt,
                &record.commitment,
                &ranges,
            )?;
            let request = frame(FileResumeMessage::Missing {
                id,
                attempt,
                ranges: ranges.clone(),
                binding,
            });
            negotiation.observe(ResumeWireActor::Receiver, &request)?;
            let data = shared
                .transfer_registry
                .lock()
                .await
                .register_data_rendezvous(wire_key, TransferKind::SingleFile);
            write_cbor_frame_with_timeout(
                &mut send,
                &TransferMessage::Resume(request),
                MAX_CONTROL_FRAME_BYTES,
                timeout,
            )
            .await?;
            let TransferMessage::Resume(start) = ctrl.next_frame_with_timeout(timeout).await?
            else {
                return Err(ProtocolError::Violation("expected resume start".into()).into());
            };
            negotiation.observe(ResumeWireActor::Sender, &start)?;
            if !authorized(&shared, view.local_id, peer, &record).await {
                return Err(CoreError::LocalNotTrusted(peer));
            }
            publish_transfer_state(&shared, &mut view, TransferState::Streaming).await;
            let Ok(Ok(IncomingDataStream::SingleFile(mut stream))) =
                tokio::time::timeout(timeout, data).await
            else {
                return Err(CoreError::TimedOut("await resume data stream".into()));
            };
            let mut source = IrohTransferSource(&mut stream);
            let receive = stream_recv_resume_verified(
                &mut source,
                &active.staged,
                &active.proof,
                &mut active.record,
                &ranges,
                &shared.budgets,
                cancel_flag.clone(),
                progress.clone(),
                tracker.clone(),
            );
            tokio::select! {
                biased;
                result = receive => result?,
                result = ctrl.next_frame() =>
                    return Err(crate::resume_attempt::streaming_control_error(result, attempt)),
            }
            Ok::<_, CoreError>(ReceiverTransferFsm::from_resume_start(&negotiation)?)
        };
        tokio::select! {
            biased;
            _ = cancel.changed() => Err(TransferError::Cancelled.into()),
            error = crate::resume_attempt::idle_deadline(&progress, shared.config.transfer_idle_timeout) => Err(error),
            result = play => result,
        }
    };
    cancel_flag.store(attempt_result.is_err(), Ordering::SeqCst);
    tracker.wait_idle().await;
    view.resume_payload_bytes = Some(progress.load(Ordering::Relaxed));
    let (staged, proof, checkpoint, reservation) = active.into_parts();
    drop(proof);
    let authorized =
        attempt_result.is_ok() && authorized(&shared, view.local_id, peer, &record).await;
    let state = match attempt_result {
        Ok(mut fsm) if authorized => {
            run_receiver_finalize(
                &shared,
                verified.negotiated_version,
                root,
                staged,
                record.commitment.bao_root,
                &mut fsm,
                &mut view,
                attempt,
                &mut send,
                &mut ctrl,
                &mut cancel,
                cancel_flag,
            )
            .await
        }
        Err(
            CoreError::Transport(_)
            | CoreError::TimedOut(_)
            | CoreError::Transfer(TransferError::ResumeInterrupted),
        ) if cancel.borrow().is_none() => {
            crate::resume_recovery::retain_interrupted(
                &shared,
                root,
                staged,
                checkpoint,
                reservation,
            )
            .await;
            finalize_transfer_record(
                &shared,
                view,
                TransferState::Failed {
                    reason: "retry interrupted".into(),
                },
            )
            .await;
            return Ok(());
        }
        result => {
            cleanup_staged_async(&shared, root, staged).await;
            let reason = (*cancel.borrow()).unwrap_or({
                if matches!(result, Err(CoreError::Transfer(TransferError::Cancelled))) {
                    TransferCancelReason::UserCancelled
                } else {
                    TransferCancelReason::TrustRevoked
                }
            });
            match result {
                Ok(_)
                | Err(
                    CoreError::LocalNotTrusted(_) | CoreError::Transfer(TransferError::Cancelled),
                ) => {
                    // The cancel ends eligibility on both peers; tell the sender.
                    send_transfer_cancel(&mut send, attempt, reason, timeout).await;
                    TransferState::Cancelled {
                        reason: format!("{reason:?}"),
                    }
                }
                Err(error) => TransferState::Failed {
                    reason: error.to_string(),
                },
            }
        }
    };
    drop((reservation, active_permit));
    finalize_transfer_record(&shared, view, state).await;
    crate::resume_commands::publish_resumable(&shared).await;
    Ok(())
}

/// The attempt is still registered, uncancelled, within its eligibility period,
/// and bound to the sender's original trust generation.
async fn authorized(
    shared: &RuntimeShared,
    local_id: u64,
    peer: dropsite_identity::DeviceId,
    record: &dropsite_transfers::SingleFileResumeCheckpoint,
) -> bool {
    crate::resume_recovery::within_expiry(&shared.config, record.accepted_at_unix)
        && shared
            .check_transfer_authorized(local_id, peer)
            .await
            .is_ok()
}

/// Return an unactivated claim to Core ownership with its lock and quota, or
/// discard it when the retained limits no longer admit it.
async fn return_retained(
    shared: &Arc<RuntimeShared>,
    root: Arc<dropsite_transfers::ConfinedReceiveRoot>,
    key: String,
    claim: dropsite_transfers::RetainedResumeClaim,
) {
    let mut owned = shared.retained_resumes.lock().await;
    if crate::resume_recovery::can_retain(&owned, &claim) {
        owned.insert(key, claim);
        drop(owned);
    } else {
        drop(owned);
        // Failures are kept and surfaced by `discard_claim`.
        let _ = crate::resume_lifecycle::discard_claim(shared, root, claim).await;
    }
    crate::resume_commands::publish_resumable(shared).await;
}
