use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use dropsite_protocol::{
    FolderMessage, ReceiverFolderFsm, TransferCancelReason, TransferId,
    finalize_phase_deadline_secs,
};
use dropsite_transfers::{
    BudgetedFolderManifest, ConfinedReceiveRoot, DurabilityLevel, FinalizeOutcome, RecoveryOutcome,
    StagedFolderTransfer, TransferError, finalize_folder_durable_guarded,
    finalize_resumed_folder_durable_guarded, recover_staging_for_receiver,
};
use tokio::sync::watch;

use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_io::{
    FolderControlFrameReader, FolderControlFrameWriter, check_folder_auth_or_cancel,
    classify_folder_read_error, cleanup_staged_folder_async,
    handle_terminal_or_bad_folder_recv_msg, send_folder_cancel,
};
use crate::publication_guard::PublicationGuard;
use crate::transfer_io::{PREPARE_HEARTBEAT_INTERVAL, publish_transfer_state};
use crate::transfer_state::{TransferState, TransferView};
use crate::transfer_stream_recv_fin::record_staging_cleanup_error;

/// Outcome of journal-aware post-failure recovery (`P1-03`).
pub(crate) enum FinalizeFailureRecovery {
    ConfirmedPreCommit,
    PreserveAsUncertain { final_name: String, reason: String },
}

/// Route finalization errors and blocking-worker panics through journal-aware recovery instead of
/// generic staging deletion (`P1-03`). Never deletes potentially committed recovery evidence when
/// the commit boundary is unknown.
pub(crate) async fn recover_after_finalize_failure_async(
    shared: &Arc<RuntimeShared>,
    recv_root: Arc<ConfinedReceiveRoot>,
    staging_key: String,
    desired_name: String,
    err_desc: String,
) -> FinalizeFailureRecovery {
    let key_c = staging_key.clone();
    let budgets = shared.budgets.clone();
    let receiver = shared.identity.device_id();
    let rec_res = tokio::task::spawn_blocking(move || {
        recover_staging_for_receiver(&recv_root, &key_c, &budgets, receiver)
    })
    .await;
    match rec_res {
        // Only positive journaled abandonment confirms pre-commit; a missing record (`NoRecord`)
        // or journal-less residual staging directory (`CleanedUnjournaledStaging`, e.g. post-commit
        // cleanup interrupted after deleting `finalize.cbor`) cannot rule out publication and must
        // preserve uncertainty.
        Ok(Ok(RecoveryOutcome::CleanedAbandonedStaging)) => {
            FinalizeFailureRecovery::ConfirmedPreCommit
        }
        Ok(Ok(RecoveryOutcome::CleanedUnjournaledStaging)) => {
            FinalizeFailureRecovery::PreserveAsUncertain {
                final_name: desired_name,
                reason: format!(
                    "{err_desc}; journal-less staging cleaned during post-failure recovery (commit boundary unknown)"
                ),
            }
        }
        Ok(Ok(RecoveryOutcome::NoRecord)) => FinalizeFailureRecovery::PreserveAsUncertain {
            final_name: desired_name,
            reason: format!(
                "{err_desc}; staging record absent during post-failure recovery (commit boundary unknown)"
            ),
        },
        Ok(Ok(
            RecoveryOutcome::RetainedSingleFileResume
            | RecoveryOutcome::RetainedFolderResume
            | RecoveryOutcome::DiscardedIneligibleResume
            | RecoveryOutcome::PreservedForeignResume,
        )) => FinalizeFailureRecovery::PreserveAsUncertain {
            final_name: desired_name,
            reason: format!(
                "{err_desc}; a resume record exists but the publication boundary is unknown"
            ),
        },
        Ok(Ok(RecoveryOutcome::RecoveredCompleted { final_name })) => {
            FinalizeFailureRecovery::PreserveAsUncertain {
                final_name,
                reason: format!(
                    "{err_desc}; post-commit item verified and preserved by journal recovery"
                ),
            }
        }
        Ok(Ok(
            RecoveryOutcome::RecoveredIdentityUncertain { final_name, reason }
            | RecoveryOutcome::RecoveredContentUncertain { final_name, reason },
        )) => FinalizeFailureRecovery::PreserveAsUncertain {
            final_name,
            reason: format!("{err_desc}; {reason}"),
        },
        Ok(Ok(RecoveryOutcome::SkippedLiveTransfer)) => {
            record_staging_cleanup_error(
                shared,
                &staging_key,
                "journal recovery skipped live lock".into(),
            )
            .await;
            FinalizeFailureRecovery::PreserveAsUncertain {
                final_name: desired_name,
                reason: format!(
                    "{err_desc}; commit boundary unknown (staging preserved for recovery)"
                ),
            }
        }
        Ok(Err(e)) => {
            record_staging_cleanup_error(
                shared,
                &staging_key,
                format!("journal recovery error: {e}"),
            )
            .await;
            FinalizeFailureRecovery::PreserveAsUncertain {
                final_name: desired_name,
                reason: format!("{err_desc}; journal recovery deferred ({e}); staging preserved"),
            }
        }
        Err(e) => {
            record_staging_cleanup_error(
                shared,
                &staging_key,
                format!("journal recovery worker panicked: {e}"),
            )
            .await;
            FinalizeFailureRecovery::PreserveAsUncertain {
                final_name: desired_name,
                reason: format!("{err_desc}; journal recovery worker panicked; staging preserved"),
            }
        }
    }
}

pub(crate) struct VerifiedFolder {
    pub tree_root: [u8; 32],
    pub files_durability: DurabilityLevel,
    pub file_roots: Option<Vec<[u8; 32]>>,
}

/// Phase 4 durable atomic folder publication enforcing pre-commit vs post-commit boundaries,
/// an explicit overall finalize deadline (`P2-2`), journal-aware error/panic recovery (`P1-03`),
/// and keeping `BudgetedFolderManifest` alive strictly past `file_roots` and finalization.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_folder_receiver_finalize(
    shared: &Arc<RuntimeShared>,
    recv_root: Arc<ConfinedReceiveRoot>,
    staged: StagedFolderTransfer,
    manifest: Arc<BudgetedFolderManifest>,
    recv_res: VerifiedFolder,
    fsm: &mut ReceiverFolderFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut FolderControlFrameWriter,
    ctrl_rx: &mut FolderControlFrameReader,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    cancel_flag: Arc<AtomicBool>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let staging_key = staged.staging_key.clone();
    let dir_count = manifest.dirs().len() as u64;
    let max_dirs_synced = dir_count.saturating_add(1);
    let tree_root = recv_res.tree_root;

    if fsm.on_tree_verified(tree_root).is_err() {
        drop(recv_res.file_roots);
        drop(manifest);
        cleanup_staged_folder_async(shared, recv_root, staged).await;
        return TransferState::Failed {
            reason: "invalid folder receiver finalizing transition".into(),
        };
    }
    view.bao_root_hex = Some(hex::encode(tree_root));
    view.bytes_transferred = view.total_bytes;
    publish_transfer_state(shared, view, TransferState::Finalizing).await;

    if let Some(term) = check_folder_auth_or_cancel(
        shared,
        view.local_id,
        view.peer_device_id,
        send,
        tid,
        setup_timeout,
    )
    .await
    {
        drop(recv_res.file_roots);
        drop(manifest);
        if let Some(error) = cleanup_staged_folder_async(shared, recv_root, staged).await {
            return TransferState::Failed {
                reason: format!("{term:?}; staging cleanup failed: {error}"),
            };
        }
        return term;
    }

    let guard = PublicationGuard::new(shared, view.local_id, view.peer_device_id).await;
    let denied = guard.denied.clone();
    let dirs_synced = Arc::new(AtomicU64::new(0));
    let hooks = shared.config.finalize_fault_hooks;
    let mut fin_task = tokio::task::spawn_blocking({
        let rr = recv_root.clone();
        let budgets_fin = shared.budgets.clone();
        let cf = cancel_flag.clone();
        let ds = dirs_synced.clone();
        let file_roots = recv_res.file_roots;
        let files_dur = recv_res.files_durability;
        move || {
            let on_progress = |n| ds.store(n, Ordering::Relaxed);
            let commit: dropsite_transfers::CommitGuard<'_> = &|rename| guard.commit(rename);
            let res = if let Some(file_roots) = file_roots {
                finalize_folder_durable_guarded(
                    &rr,
                    staged,
                    &manifest,
                    tree_root,
                    &file_roots,
                    files_dur,
                    &budgets_fin,
                    &cf,
                    hooks,
                    commit,
                    on_progress,
                )
            } else {
                finalize_resumed_folder_durable_guarded(
                    &rr,
                    staged,
                    &manifest,
                    tree_root,
                    files_dur,
                    &budgets_fin,
                    &cf,
                    hooks,
                    commit,
                    on_progress,
                )
            };
            drop(manifest);
            res
        }
    });

    let mut local_cancelled = false;
    let mut timed_out = false;
    let mut remote_abort: Option<TransferState> = None;
    let mut ctrl_closed = false;
    let mut hb_tick = tokio::time::interval(PREPARE_HEARTBEAT_INTERVAL);
    hb_tick.tick().await;
    let finalize_deadline =
        tokio::time::sleep(Duration::from_secs(finalize_phase_deadline_secs(dir_count)));
    tokio::pin!(finalize_deadline);
    let mut last_synced = 0u64;

    let fin_res = loop {
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed(), if !local_cancelled => {
                local_cancelled = true;
                cancel_flag.store(true, Ordering::SeqCst);
            }
            () = &mut finalize_deadline, if !timed_out => {
                // P2-2: Signal pre-commit cancel on overall finalize deadline while STILL joining `fin_task`.
                timed_out = true;
                cancel_flag.store(true, Ordering::SeqCst);
            }
            remote = ctrl_rx.next_frame(), if !ctrl_closed && remote_abort.is_none() => match remote {
                Ok(f) => {
                    let st = handle_terminal_or_bad_folder_recv_msg(fsm, &f.msg, send, tid, setup_timeout, "Finalizing").await;
                    cancel_flag.store(true, Ordering::SeqCst);
                    remote_abort = Some(st);
                }
                Err(e) => {
                    if matches!(e, crate::CoreError::Protocol(_)) {
                        let st = classify_folder_read_error(e, send, tid, setup_timeout, "Finalizing").await;
                        cancel_flag.store(true, Ordering::SeqCst);
                        remote_abort = Some(st);
                    } else {
                        ctrl_closed = true;
                    }
                }
            },
            _ = hb_tick.tick(), if !local_cancelled && !timed_out && remote_abort.is_none() && !ctrl_closed => {
                let cur = dirs_synced.load(Ordering::Relaxed).min(max_dirs_synced);
                if cur > last_synced && cur <= max_dirs_synced
                    && let Ok(prog) = fsm.on_local_finalize_progress(cur)
                {
                    last_synced = cur;
                    view.dirs_synced = cur;
                    mutate_snapshot(shared, |st| { st.active_transfers.insert(view.local_id, view.clone()); }).await;
                    let _ = send.write_cbor_cancellable(&FolderMessage::FinalizeProgress(prog), setup_timeout, cancel_rx).await;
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
            view.dirs_synced = max_dirs_synced;
            view.durability = Some(durability);
            if remote_abort.is_none()
                && let Ok(complete) = fsm.on_durably_finalized(durability)
            {
                send.write_terminal_and_finish(&FolderMessage::Complete(complete), setup_timeout)
                    .await;
            }
            TransferState::Completed {
                final_name,
                durability,
            }
        }
        Ok(Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name, reason })) => {
            send.reset(9);
            TransferState::FinalizedDurabilityUncertain { final_name, reason }
        }
        Ok(Ok(FinalizeOutcome::CancelledBeforeCommit)) => {
            if let Some(st) = remote_abort {
                return st;
            }
            if timed_out && !local_cancelled {
                send_folder_cancel(send, tid, TransferCancelReason::TimedOut, setup_timeout).await;
                return TransferState::Failed {
                    reason: "folder finalization deadline exceeded".into(),
                };
            }
            let reason = if denied.load(Ordering::SeqCst) {
                TransferCancelReason::TrustRevoked
            } else {
                cancel_rx
                    .borrow()
                    .unwrap_or(TransferCancelReason::UserCancelled)
            };
            send_folder_cancel(send, tid, reason, setup_timeout).await;
            TransferState::Cancelled {
                reason: format!("{reason:?}"),
            }
        }
        Ok(Err(TransferError::PreCommitFailure(detail))) => {
            record_staging_cleanup_error(shared, &staging_key, detail.clone()).await;
            send_folder_cancel(send, tid, TransferCancelReason::StorageError, setup_timeout).await;
            TransferState::Failed {
                reason: format!("folder finalization failed: {detail}"),
            }
        }
        Ok(Err(e)) => {
            let err_desc = format!("folder finalization failed: {e}");
            match recover_after_finalize_failure_async(
                shared,
                recv_root,
                staging_key,
                view.file_name.clone(),
                err_desc.clone(),
            )
            .await
            {
                FinalizeFailureRecovery::ConfirmedPreCommit => {
                    send_folder_cancel(
                        send,
                        tid,
                        TransferCancelReason::StorageError,
                        setup_timeout,
                    )
                    .await;
                    TransferState::Failed { reason: err_desc }
                }
                FinalizeFailureRecovery::PreserveAsUncertain { final_name, reason } => {
                    send.reset(9);
                    TransferState::FinalizedDurabilityUncertain { final_name, reason }
                }
            }
        }
        Err(e) => {
            let err_desc = format!("folder finalization worker panicked: {e}");
            match recover_after_finalize_failure_async(
                shared,
                recv_root,
                staging_key,
                view.file_name.clone(),
                err_desc.clone(),
            )
            .await
            {
                FinalizeFailureRecovery::ConfirmedPreCommit => {
                    send_folder_cancel(
                        send,
                        tid,
                        TransferCancelReason::StorageError,
                        setup_timeout,
                    )
                    .await;
                    TransferState::Failed { reason: err_desc }
                }
                FinalizeFailureRecovery::PreserveAsUncertain { final_name, reason } => {
                    send.reset(9);
                    TransferState::FinalizedDurabilityUncertain { final_name, reason }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreConfig;
    use crate::engine::start_core_with_config;
    use dropsite_identity::{FileTrustStore, LocalIdentity};
    use dropsite_transport::{InterfacePolicy, LanTransportConfig};

    #[tokio::test]
    async fn missing_staging_record_preserves_conservative_uncertainty() {
        let recv_dir = tempfile::tempdir().unwrap();
        let id = LocalIdentity::generate("fin-norecord").unwrap();
        let core = start_core_with_config(
            id,
            Arc::new(FileTrustStore::ephemeral()),
            CoreConfig {
                transport: LanTransportConfig {
                    enable_mdns: false,
                    interface_policy: InterfacePolicy::LoopbackOnly,
                    ..Default::default()
                },
                receive_dir: Some(recv_dir.path().to_path_buf()),
                ..CoreConfig::default()
            },
        )
        .await
        .unwrap();
        let root = Arc::new(ConfinedReceiveRoot::open(recv_dir.path()).unwrap());
        let shared = core.shared_for_test();
        let key = "0123456789abcdef0123456789abcdef";
        for residual_staging in [false, true] {
            if residual_staging {
                let budgets = &shared.budgets;
                let staged = root
                    .create_staged_folder_transfer(
                        key,
                        budgets.try_acquire_open_file().unwrap(),
                        budgets.try_acquire_open_file().unwrap(),
                        budgets.try_acquire_open_file().unwrap(),
                    )
                    .unwrap();
                drop(staged);
            }
            let outcome = recover_after_finalize_failure_async(
                &shared,
                root.clone(),
                key.into(),
                "missing_folder".into(),
                "simulated worker panic".into(),
            )
            .await;
            assert!(
                matches!(
                    outcome,
                    FinalizeFailureRecovery::PreserveAsUncertain { ref final_name, ref reason }
                        if final_name == "missing_folder" && reason.contains("commit boundary unknown")
                ),
                "expected commit uncertainty with residual_staging={residual_staging}"
            );
            assert!(
                !recv_dir
                    .path()
                    .join(dropsite_transfers::STAGING_DIR_NAME)
                    .join(key)
                    .exists()
            );
        }
        core.shutdown().await;
    }
}
