use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, ReceiverTransferFsm, TransferCancelReason, TransferId,
    TransferMessage,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, FinalizeOutcome, StagedCleanupHandle, StagedTransfer, TransferError,
    finalize_transfer_durable_guarded,
};
use dropsite_transport::IrohSendStream;
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::MAX_RETAINED_STAGING_CLEANUP_ERRORS;
use crate::transfer_inbound_active::{send_protocol_error, send_transfer_cancel};
use crate::transfer_io::{ControlFrameReader, classify_control_read_error, publish_transfer_state};
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::write_cbor_frame_with_timeout;

/// Phase 4 durable atomic finalization enforcing exact pre-commit vs post-commit ordering across
/// local cancel, trust revocation, AND authoritative remote control frames (`P1-12`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_receiver_finalize(
    shared: &Arc<RuntimeShared>,
    negotiated_version: u16,
    recv_root: Arc<ConfinedReceiveRoot>,
    staged: StagedTransfer,
    bao_root: [u8; 32],
    fsm: &mut ReceiverTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    cancel_flag: Arc<AtomicBool>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let staging_key = staged.staging_key.clone();

    if fsm.on_payload_verified().is_err() {
        cleanup_staged_async(shared, recv_root, staged).await;
        return TransferState::Failed {
            reason: "invalid receiver finalizing transition".into(),
        };
    }
    view.bytes_transferred = view.total_bytes;
    publish_transfer_state(shared, view, TransferState::Finalizing).await;

    if let Some(term) = check_auth_or_cancel(
        shared,
        view.local_id,
        view.peer_device_id,
        send,
        tid,
        setup_timeout,
    )
    .await
    {
        if let Some(error) = cleanup_staged_async(shared, recv_root, staged).await {
            return TransferState::Failed {
                reason: format!("{term:?}; staging cleanup failed: {error}"),
            };
        }
        return term;
    }

    let desired_name = view.file_name.clone();
    let total_bytes = view.total_bytes;
    let hooks = shared.config.finalize_fault_hooks;
    let guard =
        crate::publication_guard::PublicationGuard::new(shared, view.local_id, view.peer_device_id)
            .await;
    let denied = guard.denied.clone();
    let mut fin_task = tokio::task::spawn_blocking({
        let rr = recv_root.clone();
        let cf = cancel_flag.clone();
        move || {
            finalize_transfer_durable_guarded(
                &rr,
                staged,
                &desired_name,
                total_bytes,
                bao_root,
                &cf,
                hooks,
                &|rename| guard.commit(rename),
            )
        }
    });

    // P1-12: Continue observing local cancel/revoke AND remote control frames while finalizing!
    // Always join `fin_task` so post-commit files are preserved and worker permits drop cleanly.
    let mut local_cancelled = false;
    let mut remote_abort: Option<TransferState> = None;
    let mut ctrl_closed = false;

    let fin_res = loop {
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed(), if !local_cancelled => {
                local_cancelled = true;
                cancel_flag.store(true, Ordering::SeqCst);
            }
            remote = ctrl_rx.next_frame(), if !ctrl_closed && remote_abort.is_none() => {
                match remote {
                    Ok(msg) => {
                        let st = handle_terminal_or_bad_recv_msg(fsm, &msg, send, tid, setup_timeout, "Finalizing").await;
                        cancel_flag.store(true, Ordering::SeqCst);
                        remote_abort = Some(st);
                    }
                    Err(e) => {
                        // Transport EOF/reset during finalization does NOT abort an already-verified payload
                        // unless it is a protocol violation; stop polling the closed control stream.
                        if matches!(e, crate::CoreError::Protocol(_)) {
                            let st = classify_control_read_error(e, send, tid, setup_timeout, "Finalizing").await;
                            cancel_flag.store(true, Ordering::SeqCst);
                            remote_abort = Some(st);
                        } else {
                            ctrl_closed = true;
                        }
                    }
                }
            }
            res = &mut fin_task => break res,
        }
    };

    match fin_res {
        Ok(Ok(FinalizeOutcome::DurablyCompleted {
            final_name,
            durability,
            cleanup_error,
        })) => {
            if let Some(err) = cleanup_error {
                record_staging_cleanup_error(shared, &staging_key, err).await;
            }
            // Commit boundary crossed! Preserve local durability in CoreSnapshot while mapping
            // wire `TransferComplete.durability` for the negotiated protocol version (`P1-01`).
            view.durability = Some(durability);
            if remote_abort.is_none()
                && let Ok(complete) =
                    fsm.on_durably_finalized_for_version(durability, negotiated_version)
            {
                let _ = write_cbor_frame_with_timeout(
                    send,
                    &TransferMessage::Complete(complete),
                    MAX_CONTROL_FRAME_BYTES,
                    setup_timeout,
                )
                .await;
                let _ = send.finish();
                let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged())
                    .await;
            }
            TransferState::Completed {
                final_name,
                durability,
            }
        }
        Ok(Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name, reason })) => {
            // File committed on disk; NEVER send TransferComplete and NEVER delete recovery record!
            let _ = send.reset(9);
            TransferState::FinalizedDurabilityUncertain { final_name, reason }
        }
        Ok(Ok(FinalizeOutcome::CancelledBeforeCommit)) => {
            if let Some(st) = remote_abort {
                return st;
            }
            if denied.load(Ordering::SeqCst) {
                send_transfer_cancel(send, tid, TransferCancelReason::TrustRevoked, setup_timeout)
                    .await;
                return TransferState::Cancelled {
                    reason: "TrustRevoked".into(),
                };
            }
            let reason = cancel_rx
                .borrow()
                .unwrap_or(TransferCancelReason::UserCancelled);
            send_transfer_cancel(send, tid, reason, setup_timeout).await;
            TransferState::Cancelled {
                reason: format!("{reason:?}"),
            }
        }
        Ok(Err(TransferError::PreCommitFailure(detail))) => {
            record_staging_cleanup_error(shared, &staging_key, detail.clone()).await;
            send_transfer_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout)
                .await;
            TransferState::Failed {
                reason: format!("finalization failed: {detail}"),
            }
        }
        Ok(Err(e)) => {
            let err_desc = format!("finalization failed: {e}");
            match crate::folder_stream_recv_fin::recover_after_finalize_failure_async(
                shared,
                recv_root,
                staging_key,
                view.file_name.clone(),
                err_desc.clone(),
            )
            .await
            {
                crate::folder_stream_recv_fin::FinalizeFailureRecovery::ConfirmedPreCommit => {
                    send_transfer_cancel(
                        send,
                        tid,
                        TransferCancelReason::StorageError,
                        setup_timeout,
                    )
                    .await;
                    TransferState::Failed { reason: err_desc }
                }
                crate::folder_stream_recv_fin::FinalizeFailureRecovery::PreserveAsUncertain {
                    final_name,
                    reason,
                } => {
                    let _ = send.reset(9);
                    TransferState::FinalizedDurabilityUncertain { final_name, reason }
                }
            }
        }
        Err(e) => {
            let err_desc = format!("finalization worker panicked: {e}");
            match crate::folder_stream_recv_fin::recover_after_finalize_failure_async(
                shared,
                recv_root,
                staging_key,
                view.file_name.clone(),
                err_desc.clone(),
            )
            .await
            {
                crate::folder_stream_recv_fin::FinalizeFailureRecovery::ConfirmedPreCommit => {
                    send_transfer_cancel(
                        send,
                        tid,
                        TransferCancelReason::StorageError,
                        setup_timeout,
                    )
                    .await;
                    TransferState::Failed { reason: err_desc }
                }
                crate::folder_stream_recv_fin::FinalizeFailureRecovery::PreserveAsUncertain {
                    final_name,
                    reason,
                } => {
                    let _ = send.reset(9);
                    TransferState::FinalizedDurabilityUncertain { final_name, reason }
                }
            }
        }
    }
}

pub(crate) async fn check_auth_or_cancel(
    shared: &Arc<RuntimeShared>,
    local_id: u64,
    peer_id: DeviceId,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
) -> Option<TransferState> {
    let auth = shared.check_transfer_authorized(local_id, peer_id).await;
    match auth {
        Ok(()) => None,
        Err(RegisterError::NotTrusted) => {
            send_transfer_cancel(send, tid, TransferCancelReason::TrustRevoked, timeout).await;
            Some(TransferState::Cancelled {
                reason: "TrustRevoked".into(),
            })
        }
        Err(RegisterError::Cancelled(r)) => {
            send_transfer_cancel(send, tid, r, timeout).await;
            Some(TransferState::Cancelled {
                reason: format!("{r:?}"),
            })
        }
        Err(_) => Some(TransferState::Cancelled {
            reason: "transfer unregistered".into(),
        }),
    }
}

pub(crate) async fn record_staging_cleanup_error(
    shared: &Arc<RuntimeShared>,
    staging_key: &str,
    err: String,
) {
    tracing::warn!(staging_key = %staging_key, error = %err, "staging cleanup failed");
    let entry = format!("{staging_key}: {err}");
    mutate_snapshot(shared, |st| {
        st.staging_cleanup_errors.push_back(entry);
        while st.staging_cleanup_errors.len() > MAX_RETAINED_STAGING_CLEANUP_ERRORS {
            st.staging_cleanup_errors.pop_front();
        }
    })
    .await;
}

/// Clean up a pre-commit stage. A failure is surfaced in `CoreSnapshot` and
/// returned so the caller does not report a clean terminal state (`P1-17`).
pub(crate) async fn cleanup_staged_async(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    staged: StagedTransfer,
) -> Option<String> {
    let key = staged.staging_key.clone();
    let error = match tokio::task::spawn_blocking(move || staged.cleanup(&root)).await {
        Ok(Ok(())) => return None,
        Ok(Err(e)) => e.to_string(),
        Err(e) => format!("cleanup worker panicked: {e}"),
    };
    record_staging_cleanup_error(shared, &key, error.clone()).await;
    Some(error)
}

pub(crate) async fn cleanup_handle_async(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    handle: StagedCleanupHandle,
) {
    let key = handle.staging_key.clone();
    match tokio::task::spawn_blocking(move || handle.cleanup(&root)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => record_staging_cleanup_error(shared, &key, e.to_string()).await,
        Err(e) => {
            record_staging_cleanup_error(shared, &key, format!("cleanup worker panicked: {e}"))
                .await
        }
    }
}

pub(crate) async fn cleanup_staging_async(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    staging_key: String,
) {
    let key = staging_key.clone();
    match tokio::task::spawn_blocking(move || root.cleanup_transfer_staging(&staging_key)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => record_staging_cleanup_error(shared, &key, e.to_string()).await,
        Err(e) => {
            record_staging_cleanup_error(shared, &key, format!("cleanup worker panicked: {e}"))
                .await
        }
    }
}

pub(crate) async fn handle_terminal_or_bad_recv_msg(
    fsm: &mut ReceiverTransferFsm,
    msg: &TransferMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "bounds violation",
            timeout,
        )
        .await;
        return TransferState::Failed {
            reason: format!("ProtocolViolation: {e}"),
        };
    }
    match msg {
        TransferMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled {
                reason: format!("{:?}", c.reason),
            },
            Err(e) => {
                send_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid cancel frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        TransferMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed {
                reason: format!("{:?}: {}", err.code, err.detail),
            },
            Err(e) => {
                send_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid error frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        _ => {
            send_protocol_error(
                send,
                Some(tid),
                ErrorCode::InvalidStateTransition,
                "unexpected receiver control frame",
                timeout,
            )
            .await;
            TransferState::Failed {
                reason: format!("ProtocolViolation: unexpected frame in {phase}"),
            }
        }
    }
}
