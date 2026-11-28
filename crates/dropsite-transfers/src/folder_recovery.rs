use std::fs::File;
use std::io::ErrorKind;

use cap_std::fs::Dir;

use crate::confinement::ConfinedReceiveRoot;
use crate::durability::{FinalizationPhase, FolderFinalizationRecord, persist_record_durable};
use crate::folder_confinement::STAGED_FOLDER_TREE_NAME;
use crate::folder_durability::{persist_completed_folder_record, sync_folder_post_rename};
use crate::folder_recovery_manifest::{
    load_and_verify_recovery_manifest, validate_folder_journal_basic,
};
use crate::folder_recovery_tree::{TreeVerifyResult, verify_published_tree};
use crate::platform::{StagedFileEvidence, combine_durability, open_child_dir_nofollow};
use crate::recovery::{IdentityMatchQuality, RecoveryFaultHooks, RecoveryOutcome};
use crate::{OpenFilePermit, ResourceBudgetManager, TransferError};

/// Recover a folder `FolderFinalizationRecord` with pre-dispatch journal validation (`P1-02`),
/// verified commitment, crash-safe abandonment, bounded memory/handle accounting (`P1-03`/`P1-04`),
/// and persistent uncertainty classification.
#[allow(clippy::too_many_arguments)]
pub(crate) fn recover_folder_record(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
    transfer_dir: Dir,
    lock_file: File,
    transfer_dir_permit: OpenFilePermit,
    lock_permit: OpenFilePermit,
    record: FolderFinalizationRecord,
    budgets: &ResourceBudgetManager,
    hooks: RecoveryFaultHooks,
) -> Result<RecoveryOutcome, TransferError> {
    // Validate staging-key association, names, bounds, and phase-field consistency BEFORE
    // dispatching on ANY terminal or non-terminal phase (`P1-02`).
    let _ = validate_folder_journal_basic(staging_key, &record, budgets.config())?;

    let cleanup = |td: Dir, lf: File| -> Result<(), TransferError> {
        let res =
            root.cleanup_owned_folder_staging_with_hooks(staging_key, td, lf, hooks.cleanup_hooks);
        drop((transfer_dir_permit, lock_permit));
        res
    };

    match &record.phase {
        FinalizationPhase::AbortingPreCommit => {
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::CleanedAbandonedStaging);
        }
        FinalizationPhase::Completed { final_name } => {
            let name = final_name.clone();
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredCompleted { final_name: name });
        }
        FinalizationPhase::CompletedIdentityUncertain { final_name, reason } => {
            let (final_name, reason) = (final_name.clone(), reason.clone());
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredIdentityUncertain { final_name, reason });
        }
        FinalizationPhase::PublishedContentUncertain { final_name, reason } => {
            let (final_name, reason) = (final_name.clone(), reason.clone());
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredContentUncertain { final_name, reason });
        }
        FinalizationPhase::Finalizing => {}
    }

    match transfer_dir.symlink_metadata(STAGED_FOLDER_TREE_NAME) {
        Ok(_) => {
            let mut aborting = record.clone();
            aborting.phase = FinalizationPhase::AbortingPreCommit;
            {
                let _rec_permit = budgets.try_acquire_open_file()?;
                let _ = persist_record_durable(&transfer_dir, &aborting)?;
            }
            if hooks.simulate_crash_after_phase_persist {
                return Err(TransferError::Io(
                    "simulated crash after persisting AbortingPreCommit".into(),
                ));
            }
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::CleanedAbandonedStaging);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(TransferError::Io(format!(
                "inspect payload-tree for `{staging_key}` failed: {e}"
            )));
        }
    }

    let verified = load_and_verify_recovery_manifest(&transfer_dir, staging_key, &record, budgets)?;
    let pub_permit = budgets.try_acquire_open_file()?;
    let (published_dir, actual_root_ev) = open_child_dir_nofollow(
        root.root_dir(),
        &record.attempted_name,
        Some(root.root_identity()),
    )
    .map_err(|e| {
        TransferError::Io(format!(
            "published folder `{}` missing or non-directory during recovery: {e}",
            record.attempted_name
        ))
    })?;
    let quality = verify_folder_root_evidence(&record.staged_evidence, &actual_root_ev)?;

    let verify_res = verify_published_tree(
        &published_dir,
        actual_root_ev.identity,
        &verified.manifest,
        &verified.file_roots,
        &record,
        budgets,
    )?;
    drop((published_dir, pub_permit, verified));

    match verify_res {
        TreeVerifyResult::Diverged(reason) => {
            let mut updated = record.clone();
            updated.phase = FinalizationPhase::PublishedContentUncertain {
                final_name: record.attempted_name.clone(),
                reason: reason.clone(),
            };
            {
                let _rec_permit = budgets.try_acquire_open_file()?;
                let _ = persist_record_durable(&transfer_dir, &updated)?;
            }
            if hooks.simulate_crash_after_phase_persist {
                return Err(TransferError::Io(
                    "simulated second crash after persisting PublishedContentUncertain".into(),
                ));
            }
            cleanup(transfer_dir, lock_file)?;
            Ok(RecoveryOutcome::RecoveredContentUncertain {
                final_name: record.attempted_name,
                reason,
            })
        }
        TreeVerifyResult::Verified => {
            let post_dur = sync_folder_post_rename(root, &transfer_dir, budgets)?;
            let final_dur = combine_durability(record.pre_rename_durability, post_dur);
            let mut updated = record.clone();
            let outcome = match quality {
                IdentityMatchQuality::Strong => {
                    updated.phase = FinalizationPhase::Completed {
                        final_name: record.attempted_name.clone(),
                    };
                    RecoveryOutcome::RecoveredCompleted {
                        final_name: record.attempted_name,
                    }
                }
                IdentityMatchQuality::UncertainNoBirthTime => {
                    let reason = "filesystem lacks birth-time metadata to rule out directory inode recycling; folder preserved".to_owned();
                    updated.phase = FinalizationPhase::CompletedIdentityUncertain {
                        final_name: record.attempted_name.clone(),
                        reason: reason.clone(),
                    };
                    RecoveryOutcome::RecoveredIdentityUncertain {
                        final_name: record.attempted_name,
                        reason,
                    }
                }
            };
            let _ = persist_completed_folder_record(
                &transfer_dir,
                &mut updated,
                final_dur,
                budgets,
                None,
            )?;
            if hooks.simulate_crash_after_phase_persist {
                return Err(TransferError::Io(
                    "simulated second crash after persisting recovery phase".into(),
                ));
            }
            cleanup(transfer_dir, lock_file)?;
            Ok(outcome)
        }
    }
}

fn verify_folder_root_evidence(
    expected: &StagedFileEvidence,
    actual: &StagedFileEvidence,
) -> Result<IdentityMatchQuality, TransferError> {
    if actual.identity != expected.identity {
        return Err(TransferError::Io(
            "published folder FileIdentity mismatch (refusing unrelated directory match)".into(),
        ));
    }
    match (expected.btime_nanos, actual.btime_nanos) {
        (Some(exp_b), Some(act_b)) if exp_b == act_b => Ok(IdentityMatchQuality::Strong),
        (Some(_), Some(_)) => Err(TransferError::Io(
            "published folder birth-time mismatch (recycled-inode decoy rejected)".into(),
        )),
        _ => Ok(IdentityMatchQuality::UncertainNoBirthTime),
    }
}
