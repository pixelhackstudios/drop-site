use std::fs::TryLockError;
use std::io::ErrorKind;

use crate::confinement::{ConfinedReceiveRoot, STAGED_PAYLOAD_NAME};
use crate::durability::{
    FINALIZE_RECORD_NAME, FinalizationPhase, FinalizationRecord, STREAM_HASH_BUF_BYTES,
    StoredFinalizationRecord, load_stored_record_bounded, persist_record_durable,
    stream_blake3_file_with_buf,
};
use crate::folder_recovery::recover_folder_record;
use crate::platform::{
    OpenChildDirOutcome, StagedFileEvidence, file_evidence_from_handle,
    open_child_dir_nofollow_classified,
};
use crate::resume_checkpoint::{
    RESUME_RECORD_NAME, load_single_file_resume_checkpoint, verify_single_file_resume_checkpoint,
};
use crate::staging_lock::{CleanupFaultHooks, open_or_create_staging_lock_file};
use crate::{ResourceBudgetManager, TransferBudgetConfig, TransferError, ValidatedFileName};

/// Strength of kernel identity verification during post-finalization crash recovery (`P1-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMatchQuality {
    Strong,
    UncertainNoBirthTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    RecoveredCompleted {
        final_name: String,
    },
    RecoveredIdentityUncertain {
        final_name: String,
        reason: String,
    },
    RecoveredContentUncertain {
        final_name: String,
        reason: String,
    },
    /// Positively confirmed pre-commit abandonment backed by `finalize.cbor` (`AbortingPreCommit`
    /// or `Finalizing` with intact staged payload still present prior to atomic rename).
    CleanedAbandonedStaging,
    /// Cleaned residual staging directory with no `finalize.cbor` journal present (could be a
    /// pre-journal crash or post-commit cleanup interrupted after journal deletion).
    CleanedUnjournaledStaging,
    /// A confined resume record and proof survived restart. Core must still
    /// authorize its trust generation and charge dormant resource ownership.
    RetainedSingleFileResume,
    /// Core discarded an expired, revoked, duplicate, or over-budget record.
    DiscardedIneligibleResume,
    /// The record belongs to another local identity sharing this receive
    /// directory. Core leaves it untouched and uncharged.
    PreservedForeignResume,
    SkippedLiveTransfer,
    NoRecord,
}

#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy)]
pub struct RecoveryFaultHooks {
    pub simulate_crash_after_phase_persist: bool,
    pub cleanup_hooks: CleanupFaultHooks,
}

/// Per-record isolated startup crash recovery report (`P1-11`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub outcomes: Vec<(String, RecoveryOutcome)>,
    pub errors: Vec<(String, String)>,
}

/// Verify candidate file metadata against recorded pre-rename `StagedFileEvidence` (`P1-08`).
pub fn verify_recovery_evidence(
    expected: &StagedFileEvidence,
    actual: &StagedFileEvidence,
) -> Result<IdentityMatchQuality, TransferError> {
    if actual.identity != expected.identity {
        return Err(TransferError::Io(
            "finalized candidate FileIdentity mismatch (refusing unrelated file match)".into(),
        ));
    }
    if actual.nlink != 1 {
        return Err(TransferError::Io(format!(
            "finalized candidate has unexpected link count {} (refusing hardlinked decoy)",
            actual.nlink
        )));
    }
    if actual.size != expected.size {
        return Err(TransferError::Io(format!(
            "finalized candidate size mismatch ({} != {})",
            actual.size, expected.size
        )));
    }
    if let (Some(exp_m), Some(act_m)) = (expected.mtime_nanos, actual.mtime_nanos)
        && exp_m != act_m
    {
        return Err(TransferError::Io(
            "finalized candidate mtime mismatch (possible recycled-inode replacement)".into(),
        ));
    }
    match (expected.btime_nanos, actual.btime_nanos) {
        (Some(exp_b), Some(act_b)) if exp_b == act_b => Ok(IdentityMatchQuality::Strong),
        (Some(_), Some(_)) => Err(TransferError::Io(
            "finalized candidate birth-time mismatch (recycled-inode decoy rejected)".into(),
        )),
        _ => Ok(IdentityMatchQuality::UncertainNoBirthTime),
    }
}

fn validate_single_file_journal_basic(
    staging_key: &str,
    rec: &FinalizationRecord,
) -> Result<(), TransferError> {
    if rec.staging_key != staging_key {
        return Err(TransferError::Io(format!(
            "single-file finalize.cbor staging_key `{}` mismatches `{staging_key}`",
            rec.staging_key
        )));
    }
    ValidatedFileName::parse(&rec.desired_name)
        .map_err(|e| TransferError::Io(format!("invalid desired_name: {e}")))?;
    ValidatedFileName::parse(&rec.attempted_name)
        .map_err(|e| TransferError::Io(format!("invalid attempted_name: {e}")))?;
    match &rec.phase {
        FinalizationPhase::Completed { final_name } => {
            ValidatedFileName::parse(final_name)
                .map_err(|e| TransferError::Io(format!("invalid final_name: {e}")))?;
            if final_name != &rec.attempted_name {
                return Err(TransferError::Io(format!(
                    "terminal final_name `{final_name}` contradicts `{}`",
                    rec.attempted_name
                )));
            }
        }
        FinalizationPhase::CompletedIdentityUncertain { final_name, reason }
        | FinalizationPhase::PublishedContentUncertain { final_name, reason } => {
            ValidatedFileName::parse(final_name)
                .map_err(|e| TransferError::Io(format!("invalid final_name: {e}")))?;
            if final_name != &rec.attempted_name || reason.trim().is_empty() {
                return Err(TransferError::Io(
                    "contradictory uncertain terminal single-file finalize.cbor".into(),
                ));
            }
        }
        FinalizationPhase::Finalizing | FinalizationPhase::AbortingPreCommit => {}
    }
    Ok(())
}

/// Recover or safely clean up a single `.dropsite-staging/<staging_key>/` entry (M1.2-compatible).
pub fn recover_post_finalization_crash(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
) -> Result<RecoveryOutcome, TransferError> {
    recover_post_finalization_crash_with_budgets_and_hooks(
        root,
        staging_key,
        &ResourceBudgetManager::new(TransferBudgetConfig::default()),
        RecoveryFaultHooks::default(),
    )
}

/// Budget-owned single-entry recovery (`P1-02`, `P1-04`).
pub fn recover_post_finalization_crash_with_budgets(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
    budgets: &ResourceBudgetManager,
) -> Result<RecoveryOutcome, TransferError> {
    recover_post_finalization_crash_with_budgets_and_hooks(
        root,
        staging_key,
        budgets,
        RecoveryFaultHooks::default(),
    )
}

#[doc(hidden)]
pub fn recover_post_finalization_crash_with_hooks(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
    hooks: RecoveryFaultHooks,
) -> Result<RecoveryOutcome, TransferError> {
    recover_post_finalization_crash_with_budgets_and_hooks(
        root,
        staging_key,
        &ResourceBudgetManager::new(TransferBudgetConfig::default()),
        hooks,
    )
}

#[doc(hidden)]
pub fn recover_post_finalization_crash_with_budgets_and_hooks(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
    budgets: &ResourceBudgetManager,
    hooks: RecoveryFaultHooks,
) -> Result<RecoveryOutcome, TransferError> {
    let coord_permit = budgets.try_acquire_open_file()?;
    let coord_lock = root.acquire_coord_lock()?;
    let transfer_dir_permit = budgets.try_acquire_open_file()?;
    let transfer_dir = match open_child_dir_nofollow_classified(
        root.staging_dir(),
        staging_key,
        Some(root.staging_identity()),
    )? {
        OpenChildDirOutcome::Opened(d, _) => d,
        OpenChildDirOutcome::NotFound => return Ok(RecoveryOutcome::NoRecord),
        OpenChildDirOutcome::NotDirectoryOrLink(detail) => {
            return Err(TransferError::Io(format!(
                "hostile staging entry `{staging_key}` rejected: {detail}"
            )));
        }
    };
    let lock_permit = budgets.try_acquire_open_file()?;
    let lock_file = open_or_create_staging_lock_file(&transfer_dir, root.staging_identity())?;
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(RecoveryOutcome::SkippedLiveTransfer),
        Err(TryLockError::Error(e)) => {
            return Err(TransferError::Io(format!(
                "check staging lock `{staging_key}` failed: {e}"
            )));
        }
    }
    drop((coord_lock, coord_permit));

    match transfer_dir.symlink_metadata(FINALIZE_RECORD_NAME) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            match transfer_dir.symlink_metadata(RESUME_RECORD_NAME) {
                Ok(_) => {
                    let record = load_single_file_resume_checkpoint(&transfer_dir, budgets)?;
                    if record.staging_key != staging_key {
                        return Err(TransferError::Io(
                            "resume record staging identity mismatch".into(),
                        ));
                    }
                    let _ = verify_single_file_resume_checkpoint(&transfer_dir, &record, budgets)?;
                    drop((transfer_dir, lock_file, transfer_dir_permit, lock_permit));
                    return Ok(RecoveryOutcome::RetainedSingleFileResume);
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(TransferError::Io(format!(
                        "inspect resume.cbor for `{staging_key}` failed: {err}"
                    )));
                }
            }
            let res = root.cleanup_owned_folder_staging_with_hooks(
                staging_key,
                transfer_dir,
                lock_file,
                hooks.cleanup_hooks,
            );
            drop((transfer_dir_permit, lock_permit));
            res?;
            return Ok(RecoveryOutcome::CleanedUnjournaledStaging);
        }
        Err(e) => {
            return Err(TransferError::Io(format!(
                "inspect finalize.cbor for `{staging_key}` failed: {e}"
            )));
        }
    }

    let stored = {
        let _journal_permit = budgets.try_acquire_open_file()?;
        load_stored_record_bounded(&transfer_dir)?
    };
    let record = match stored {
        StoredFinalizationRecord::Folder(folder_rec) => {
            return recover_folder_record(
                root,
                staging_key,
                transfer_dir,
                lock_file,
                transfer_dir_permit,
                lock_permit,
                folder_rec,
                budgets,
                hooks,
            );
        }
        StoredFinalizationRecord::SingleFile(single_rec) => single_rec,
    };

    validate_single_file_journal_basic(staging_key, &record)?;
    let cleanup = |td, lf| {
        let res = root.cleanup_owned_staging_with_hooks(staging_key, td, lf, hooks.cleanup_hooks);
        drop((transfer_dir_permit, lock_permit));
        res
    };

    match &record.phase {
        FinalizationPhase::AbortingPreCommit => {
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::CleanedAbandonedStaging);
        }
        FinalizationPhase::Completed { final_name } => {
            let n = final_name.clone();
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredCompleted { final_name: n });
        }
        FinalizationPhase::CompletedIdentityUncertain { final_name, reason } => {
            let (n, r) = (final_name.clone(), reason.clone());
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredIdentityUncertain {
                final_name: n,
                reason: r,
            });
        }
        FinalizationPhase::PublishedContentUncertain { final_name, reason } => {
            let (n, r) = (final_name.clone(), reason.clone());
            cleanup(transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredContentUncertain {
                final_name: n,
                reason: r,
            });
        }
        FinalizationPhase::Finalizing => {}
    }

    match transfer_dir.symlink_metadata(STAGED_PAYLOAD_NAME) {
        Ok(_) => {
            let mut aborting = record.clone();
            aborting.phase = FinalizationPhase::AbortingPreCommit;
            {
                let _p = budgets.try_acquire_open_file()?;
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
                "inspect payload.part for `{staging_key}` failed: {e}"
            )));
        }
    }

    let cand_permit = budgets.try_acquire_open_file()?;
    let mut candidate = root.open_finalized_file_readonly(&record.attempted_name)?;
    let actual_evidence = file_evidence_from_handle(&candidate)?;
    let quality = verify_recovery_evidence(&record.staged_evidence, &actual_evidence)?;
    let _hash_buf_permit = budgets.try_reserve_manifest_memory(STREAM_HASH_BUF_BYTES)?;
    let mut hash_buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    let (actual_len, actual_hash) = stream_blake3_file_with_buf(&mut candidate, &mut hash_buf)?;
    drop((candidate, cand_permit, hash_buf, _hash_buf_permit));
    if actual_len != record.total_bytes || actual_hash != record.expected_bao_root {
        return Err(TransferError::Io(
            "finalized candidate length or BLAKE3 root mismatch during crash recovery".into(),
        ));
    }

    {
        let _sync_p = budgets.try_acquire_open_file()?;
        let _ = root.sync_root_dir()?;
    }
    let mut completed = record.clone();
    let outcome = match quality {
        IdentityMatchQuality::Strong => {
            completed.phase = FinalizationPhase::Completed {
                final_name: record.attempted_name.clone(),
            };
            RecoveryOutcome::RecoveredCompleted {
                final_name: record.attempted_name,
            }
        }
        IdentityMatchQuality::UncertainNoBirthTime => {
            let reason =
                "filesystem lacks birth-time metadata to rule out inode recycling; file preserved"
                    .to_owned();
            completed.phase = FinalizationPhase::CompletedIdentityUncertain {
                final_name: record.attempted_name.clone(),
                reason: reason.clone(),
            };
            RecoveryOutcome::RecoveredIdentityUncertain {
                final_name: record.attempted_name,
                reason,
            }
        }
    };
    {
        let _rec_p = budgets.try_acquire_open_file()?;
        let _ = persist_record_durable(&transfer_dir, &completed)?;
    }
    if hooks.simulate_crash_after_phase_persist {
        return Err(TransferError::Io(
            "simulated second crash after persisting recovery phase".into(),
        ));
    }
    cleanup(transfer_dir, lock_file)?;
    Ok(outcome)
}

/// Scan `.dropsite-staging/` on startup using default budgets (M1.2-compatible signature).
pub fn recover_all_finalizing(root: &ConfinedReceiveRoot) -> Result<RecoveryReport, TransferError> {
    recover_all_finalizing_with_budgets(
        root,
        &ResourceBudgetManager::new(TransferBudgetConfig::default()),
    )
}

/// Budget-owned startup recovery scan (`P1-02`, `P1-04`).
pub fn recover_all_finalizing_with_budgets(
    root: &ConfinedReceiveRoot,
    budgets: &ResourceBudgetManager,
) -> Result<RecoveryReport, TransferError> {
    let mut report = RecoveryReport::default();
    let mut keys = Vec::new();
    {
        let _enum_permit = budgets.try_acquire_open_file()?;
        let entries = root
            .staging_dir()
            .entries()
            .map_err(|e| TransferError::Io(format!("read staging entries failed: {e}")))?;
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    report
                        .errors
                        .push(("<entry>".into(), format!("read staging entry failed: {e}")));
                    continue;
                }
            };
            let name = entry.file_name();
            let Some(key) = name.to_str() else { continue };
            if key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
                keys.push(key.to_owned());
            }
        }
    }
    for key in keys {
        match recover_post_finalization_crash_with_budgets(root, &key, budgets) {
            Ok(RecoveryOutcome::NoRecord) => {}
            Ok(outcome) => report.outcomes.push((key, outcome)),
            Err(err) => report.errors.push((key, err.to_string())),
        }
    }
    Ok(report)
}
