use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};

use crate::confinement::{ConfinedReceiveRoot, MAX_COLLISION_SUFFIXES};
use crate::durability::{
    FinalizationPhase, FinalizeFaultHooks, FinalizeOutcome, persist_record_durable,
};
use crate::folder_confinement::{
    STAGED_FOLDER_TREE_NAME, StagedFolderTransfer, open_staged_subdir,
};
use crate::folder_manifest::BudgetedFolderManifest;
use crate::folder_recovery_manifest::persist_recovery_manifest;
use crate::path_guard::candidate_dir_name;
use crate::platform::{
    DurabilityLevel, RenameOutcome, StagedFileEvidence, combine_durability,
    dir_evidence_from_handle, sync_dir_handle,
};
use crate::{ResourceBudgetManager, TransferError};

/// Persistent crash-recovery journal record for an atomic folder publication (`INV-FS-04`, `P1-03`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderFinalizationRecord {
    pub staging_key: String,
    pub desired_name: String,
    pub attempted_name: String,
    pub staged_evidence: StagedFileEvidence,
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub manifest_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub manifest_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub tree_root: [u8; 32],
    pub pre_rename_durability: DurabilityLevel,
    pub final_durability: Option<DurabilityLevel>,
    pub phase: FinalizationPhase,
}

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
    mut on_sync_progress: F,
) -> Result<FinalizeOutcome, TransferError>
where
    F: FnMut(u64),
{
    // 1. Bottom-up sync of all staged subdirectories, then `payload-tree/` itself (`P1-05`, `P1-06`).
    let mut durability = files_durability;
    let mut synced_dirs = 0u64;
    for dir_rel in manifest.dirs().iter().rev() {
        if cancel_flag.load(Ordering::SeqCst) {
            staged.cleanup(root)?;
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        }
        let (sub, sub_permit) =
            open_staged_subdir(&staged.tree_dir, dir_rel, staged.tree_identity, budgets)?;
        let sync_permit = budgets.try_acquire_open_file()?;
        let d = sync_dir_handle(&sub)?;
        drop(sync_permit);
        drop(sub);
        drop(sub_permit);
        durability = combine_durability(durability, d);
        synced_dirs += 1;
        on_sync_progress(synced_dirs);
    }
    let tree_dur = {
        let _sync_permit = budgets.try_acquire_open_file()?;
        sync_dir_handle(&staged.tree_dir)?
    };
    durability = combine_durability(durability, tree_dur);
    synced_dirs += 1;
    on_sync_progress(synced_dirs);

    // 2. Stream budgeted canonical recovery manifest (`manifest.cbor`) before releasing `tree_dir`.
    let man_dur = persist_recovery_manifest(&staged.transfer_dir, manifest, file_roots, budgets)?;
    durability = combine_durability(durability, man_dur);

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
            pre_rename_durability: durability,
            final_durability: None,
            phase: FinalizationPhase::Finalizing,
        };
        let rec_dur = persist_record_budgeted(&transfer_dir, &record, budgets)?;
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
        if cancel_flag.load(Ordering::SeqCst) {
            record.phase = FinalizationPhase::AbortingPreCommit;
            let _ = persist_record_budgeted(&transfer_dir, &record, budgets)?;
            root.cleanup_owned_folder_staging_with_hooks(
                &staging_key,
                transfer_dir,
                lock_file,
                hooks.pre_commit_cleanup_hooks,
            )?;
            drop(_transfer_dir_permit);
            drop(_lock_permit);
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        }

        match root.finalize_dir_candidate_atomic(
            &transfer_dir,
            STAGED_FOLDER_TREE_NAME,
            &cand,
            staged_evidence.identity,
        ) {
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
                record.final_durability = Some(final_dur);
                record.phase = FinalizationPhase::Completed {
                    final_name: cand.clone(),
                };
                let comp_dur = match persist_record_budgeted(&transfer_dir, &record, budgets) {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                            final_name: cand,
                            reason: e.to_string(),
                        });
                    }
                };
                final_dur = combine_durability(final_dur, comp_dur);
                let cleanup_error = root
                    .cleanup_owned_folder_staging(&staging_key, transfer_dir, lock_file)
                    .err()
                    .map(|e| e.to_string());
                drop(_transfer_dir_permit);
                drop(_lock_permit);
                return Ok(FinalizeOutcome::DurablyCompleted {
                    final_name: cand,
                    durability: final_dur,
                    cleanup_error,
                });
            }
        }
    }
}

fn persist_record_budgeted<T: Serialize>(
    dir: &Dir,
    record: &T,
    budgets: &ResourceBudgetManager,
) -> Result<DurabilityLevel, TransferError> {
    let _tmp_or_sync_permit = budgets.try_acquire_open_file()?;
    persist_record_durable(dir, record)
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
