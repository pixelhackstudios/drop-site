use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cap_std::fs::Dir;

use crate::confinement::{ConfinedReceiveRoot, MAX_COLLISION_SUFFIXES};
use crate::durability::{CommitGuard, FinalizationPhase, FinalizeFaultHooks, FinalizeOutcome};
use crate::folder_confinement::{STAGED_FOLDER_TREE_NAME, StagedFolderTransfer};
use crate::folder_journal::{FolderFinalizationRecord, persist_folder_record};
use crate::folder_manifest::BudgetedFolderManifest;
use crate::folder_recovery_manifest::{
    persist_recovery_manifest, verify_committed_recovery_manifest,
};
use crate::path_guard::candidate_dir_name;
use crate::platform::{
    DurabilityLevel, RenameOutcome, combine_durability, dir_evidence_from_handle, sync_dir_handle,
};
use crate::{ResourceBudgetManager, TransferError};

/// Durably publish a verified staged folder with bottom-up directory sync, streamed budgeted
/// `manifest.cbor` + `finalize.cbor` persistence, crash-safe pre-commit abandonment, pinned atomic
/// no-clobber directory rename, and honest OS durability reporting (`INV-FS-02`, `INV-FS-03`).
#[allow(clippy::too_many_arguments)]
pub fn finalize_folder_durable<F>(
    root: &ConfinedReceiveRoot,
    staged: StagedFolderTransfer,
    manifest: &BudgetedFolderManifest,
    tree_root: [u8; 32],
    file_roots: &[[u8; 32]],
    files_durability: DurabilityLevel,
    budgets: &ResourceBudgetManager,
    cancel_flag: &AtomicBool,
    on_sync_progress: F,
) -> Result<FinalizeOutcome, TransferError>
where
    F: FnMut(u64),
{
    finalize_folder_durable_with_hooks(
        root,
        staged,
        manifest,
        tree_root,
        file_roots,
        files_durability,
        budgets,
        cancel_flag,
        FinalizeFaultHooks::default(),
        on_sync_progress,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn finalize_folder_durable_with_hooks<F>(
    root: &ConfinedReceiveRoot,
    staged: StagedFolderTransfer,
    manifest: &BudgetedFolderManifest,
    tree_root: [u8; 32],
    file_roots: &[[u8; 32]],
    files_durability: DurabilityLevel,
    budgets: &ResourceBudgetManager,
    cancel_flag: &AtomicBool,
    hooks: FinalizeFaultHooks,
    on_sync_progress: F,
) -> Result<FinalizeOutcome, TransferError>
where
    F: FnMut(u64),
{
    finalize_folder_durable_guarded(
        root,
        staged,
        manifest,
        tree_root,
        file_roots,
        files_durability,
        budgets,
        cancel_flag,
        hooks,
        &|rename| {
            rename();
            true
        },
        on_sync_progress,
    )
}

/// Publish each candidate through the caller’s authorization guard.
#[allow(clippy::too_many_arguments)]
pub fn finalize_folder_durable_guarded<F>(
    root: &ConfinedReceiveRoot,
    staged: StagedFolderTransfer,
    manifest: &BudgetedFolderManifest,
    tree_root: [u8; 32],
    file_roots: &[[u8; 32]],
    files_durability: DurabilityLevel,
    budgets: &ResourceBudgetManager,
    cancel_flag: &AtomicBool,
    hooks: FinalizeFaultHooks,
    commit_guard: CommitGuard<'_>,
    on_sync_progress: F,
) -> Result<FinalizeOutcome, TransferError>
where
    F: FnMut(u64),
{
    finalize_verified_folder(
        root,
        staged,
        manifest,
        tree_root,
        files_durability,
        budgets,
        cancel_flag,
        hooks,
        commit_guard,
        on_sync_progress,
        |staged| persist_recovery_manifest(&staged.transfer_dir, manifest, file_roots, budgets),
    )
}

/// Publish a completely verified resumable folder using its committed
/// recovery archive and the same guarded journal and rename as ordinary folders.
#[allow(clippy::too_many_arguments)]
pub fn finalize_resumed_folder_durable_guarded<F>(
    root: &ConfinedReceiveRoot,
    staged: StagedFolderTransfer,
    manifest: &BudgetedFolderManifest,
    tree_root: [u8; 32],
    files_durability: DurabilityLevel,
    budgets: &ResourceBudgetManager,
    cancel_flag: &AtomicBool,
    hooks: FinalizeFaultHooks,
    commit_guard: CommitGuard<'_>,
    on_sync_progress: F,
) -> Result<FinalizeOutcome, TransferError>
where
    F: FnMut(u64),
{
    finalize_verified_folder(
        root,
        staged,
        manifest,
        tree_root,
        files_durability,
        budgets,
        cancel_flag,
        hooks,
        commit_guard,
        on_sync_progress,
        |staged| {
            verify_committed_recovery_manifest(staged, manifest, tree_root, budgets, cancel_flag)
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_verified_folder(
    root: &ConfinedReceiveRoot,
    staged: StagedFolderTransfer,
    manifest: &BudgetedFolderManifest,
    tree_root: [u8; 32],
    files_durability: DurabilityLevel,
    budgets: &ResourceBudgetManager,
    cancel_flag: &AtomicBool,
    hooks: FinalizeFaultHooks,
    commit_guard: CommitGuard<'_>,
    on_sync_progress: impl FnMut(u64),
    recovery_manifest: impl FnOnce(&StagedFolderTransfer) -> Result<DurabilityLevel, TransferError>,
) -> Result<FinalizeOutcome, TransferError> {
    let precommit_durability = staged
        .sync_manifest_dirs(manifest, budgets, cancel_flag, on_sync_progress)
        .and_then(|tree| {
            recovery_manifest(&staged).map(|archive| combine_durability(tree, archive))
        });
    let mut durability = match precommit_durability {
        Err(TransferError::Cancelled) => {
            staged
                .cleanup(root)
                .map_err(|e| TransferError::PreCommitFailure(e.to_string()))?;
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        }
        result => combine_durability(files_durability, result?),
    };

    let staged_evidence = {
        let _ev_permit = budgets.try_acquire_open_file()?;
        dir_evidence_from_handle(&staged.tree_dir)?
    };
    let StagedFolderTransfer {
        staging_key,
        transfer_dir,
        tree_dir,
        tree_identity: _,
        lock_file,
        resume_payload_active: _,
        _transfer_dir_permit,
        _tree_dir_permit,
        _lock_permit,
    } = staged;

    // Close `payload-tree/` handle before atomic rename (required on Windows; harmless on Unix).
    drop(tree_dir);
    drop(_tree_dir_permit);

    let staging_dur = {
        let _sync_permit = budgets.try_acquire_open_file()?;
        root.sync_staging_dir()?
    };
    durability = combine_durability(durability, staging_dur);
    let desired_name = manifest.root_name().as_str();
    let (mut attempt, mut cand) = root.probe_first_free_dir_candidate(desired_name)?;

    loop {
        let mut record = FolderFinalizationRecord {
            staging_key: staging_key.clone(),
            desired_name: desired_name.to_owned(),
            attempted_name: cand.clone(),
            staged_evidence: staged_evidence.clone(),
            total_bytes: manifest.total_bytes(),
            file_count: manifest.files().len() as u64,
            dir_count: manifest.dirs().len() as u64,
            manifest_bytes: manifest.manifest_bytes(),
            manifest_hash: manifest.manifest_hash(),
            tree_root,
            pre_rename_durability: DurabilityLevel::FileFlushedDirectorySyncUnavailable,
            final_durability: None,
            phase: FinalizationPhase::Finalizing,
        };
        let rec_dur = persist_folder_record(
            &transfer_dir,
            &mut record,
            budgets,
            FinalizeFaultHooks::default(),
        )?;
        durability = combine_durability(durability, rec_dur);
        if hooks.simulate_crash_before_rename {
            return Err(TransferError::Io(
                "simulated crash after Finalizing journal before atomic rename".into(),
            ));
        }
        if hooks.simulate_panic_before_rename {
            panic!("simulated worker panic after Finalizing journal before atomic rename");
        }

        if hooks.pre_rename_delay_ms > 0 {
            let end = Instant::now() + Duration::from_millis(hooks.pre_rename_delay_ms);
            while Instant::now() < end {
                if cancel_flag.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        // Pre-commit cancel boundary: persist `AbortingPreCommit` durably BEFORE deleting
        // `payload-tree/` so a crash mid-cleanup never misroutes recovery post-commit (`P1-04`).
        let mut renamed = None;
        let authorized = !cancel_flag.load(Ordering::SeqCst)
            && commit_guard(&mut || {
                // Cancellation can arrive while the guard waits for the trust lock.
                if !cancel_flag.load(Ordering::SeqCst) {
                    renamed = Some(root.finalize_dir_candidate_atomic(
                        &transfer_dir,
                        STAGED_FOLDER_TREE_NAME,
                        &cand,
                        staged_evidence.identity,
                    ));
                }
            });
        let Some(renamed) = renamed.filter(|_| authorized) else {
            record.phase = FinalizationPhase::AbortingPreCommit;
            persist_folder_record(
                &transfer_dir,
                &mut record,
                budgets,
                FinalizeFaultHooks::default(),
            )?;
            root.cleanup_owned_folder_staging_with_hooks(
                &staging_key,
                transfer_dir,
                lock_file,
                hooks.pre_commit_cleanup_hooks,
            )
            .map_err(|e| TransferError::PreCommitFailure(e.to_string()))?;
            drop(_transfer_dir_permit);
            drop(_lock_permit);
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        };

        match renamed {
            Ok(RenameOutcome::AlreadyExists) => {
                attempt += 1;
                if attempt > MAX_COLLISION_SUFFIXES {
                    return Err(TransferError::Io(format!(
                        "exhausted {MAX_COLLISION_SUFFIXES} non-clobber directory candidates"
                    )));
                }
                cand = candidate_dir_name(desired_name, attempt);
            }
            Err(TransferError::PostCommitFailure(reason)) => {
                return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                    final_name: cand,
                    reason,
                });
            }
            Err(e) => return Err(e),
            Ok(RenameOutcome::Renamed) => {
                if hooks.simulate_post_rename_verify_failure {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated post-rename directory identity verification failure"
                            .into(),
                    });
                }
                if hooks.post_rename_delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(hooks.post_rename_delay_ms));
                }
                if hooks.simulate_crash_after_rename {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated crash immediately after atomic directory rename".into(),
                    });
                }
                if hooks.simulate_panic_after_rename {
                    panic!("simulated worker panic immediately after atomic directory rename");
                }
                if hooks.simulate_post_rename_sync_failure {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated post-rename directory sync failure".into(),
                    });
                }
                let post_dur = match sync_folder_post_rename(root, &transfer_dir, budgets) {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                            final_name: cand,
                            reason: e.to_string(),
                        });
                    }
                };
                let mut final_dur = combine_durability(durability, post_dur);
                if let Some(forced) = hooks.force_durability_override {
                    final_dur = combine_durability(final_dur, forced);
                }
                record.phase = FinalizationPhase::Completed {
                    final_name: cand.clone(),
                };
                let journal_dur =
                    match persist_folder_record(&transfer_dir, &mut record, budgets, hooks) {
                        Ok(d) => d,
                        Err(e) => {
                            return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                                final_name: cand,
                                reason: e.to_string(),
                            });
                        }
                    };
                let cleanup_error = root
                    .cleanup_owned_folder_staging(&staging_key, transfer_dir, lock_file)
                    .err()
                    .map(|e| e.to_string());
                drop(_transfer_dir_permit);
                drop(_lock_permit);
                return Ok(FinalizeOutcome::DurablyCompleted {
                    final_name: cand,
                    durability: combine_durability(final_dur, journal_dur),
                    cleanup_error,
                });
            }
        }
    }
}

pub(crate) fn sync_folder_post_rename(
    root: &ConfinedReceiveRoot,
    transfer_dir: &Dir,
    budgets: &ResourceBudgetManager,
) -> Result<DurabilityLevel, TransferError> {
    let d1 = {
        let _p = budgets.try_acquire_open_file()?;
        root.sync_root_dir()?
    };
    let d2 = {
        let _p = budgets.try_acquire_open_file()?;
        sync_dir_handle(transfer_dir)?
    };
    let d3 = {
        let _p = budgets.try_acquire_open_file()?;
        root.sync_staging_dir()?
    };
    Ok(combine_durability(combine_durability(d1, d2), d3))
}
