use std::fs::TryLockError;
use std::io::ErrorKind;

use cap_std::fs::OpenOptions;

use crate::confinement::{ConfinedReceiveRoot, STAGED_PAYLOAD_NAME, STAGING_LOCK_NAME};
use crate::durability::{
    FINALIZE_RECORD_NAME, FinalizationPhase, StoredFinalizationRecord, load_stored_record_bounded,
    persist_record_durable, stream_blake3_file,
};
use crate::folder_recovery::recover_folder_record;
use crate::platform::{StagedFileEvidence, file_evidence_from_handle};
use crate::TransferError;

/// Strength of kernel identity verification during post-finalization crash recovery (`P1-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMatchQuality {
    /// Kernel `FileIdentity`, `size`, `nlink == 1`, `mtime`, AND `btime` (birth/creation time)
    /// all matched, providing stronger evidence against accidental inode recycling.
    Strong,
    /// Kernel `FileIdentity`, `size`, `nlink == 1`, and `mtime` matched, but the filesystem did
    /// not expose birth/creation time (`btime_nanos == None`), so inode recycling cannot be ruled out.
    UncertainNoBirthTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    RecoveredCompleted { final_name: String },
    /// Candidate file or folder matched identity/content, but filesystem lacked birth-time evidence
    /// to distinguish an original entry from a recycled-inode replacement (`P1-08`, `P1-10`).
    /// Preserved untouched and surfaced honestly through `CoreSnapshot`.
    RecoveredIdentityUncertain { final_name: String, reason: String },
    /// Published folder root identity matched after atomic rename, but tree contents or membership
    /// diverged (`P1-10`). Destination is preserved untouched and persisted so a second crash never
    /// upgrades this state to `RecoveredCompleted`.
    RecoveredContentUncertain { final_name: String, reason: String },
    /// Pre-commit abandoned staging directory (unlocked, no rename occurred) was verified reclaimed.
    CleanedAbandonedStaging,
    /// Staging directory is actively locked by another live DropSite process (`P1-17`); skipped untouched.
    SkippedLiveTransfer,
    NoRecord,
}

#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy)]
pub struct RecoveryFaultHooks {
    pub simulate_crash_after_phase_persist: bool,
}

/// Per-record isolated startup crash recovery report (`P1-11`): one failing entry never aborts
/// recovery of subsequent entries, and errors are explicitly surfaced rather than swallowed.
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

/// Recover or safely clean up a single `.dropsite-staging/<staging_key>/` entry (`INV-FS-04`,
/// `P1-08`, `P1-10`, `P1-11`, `P1-17`). Handles both M1.2 single-file and M1.3 folder records.
pub fn recover_post_finalization_crash(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
) -> Result<RecoveryOutcome, TransferError> {
    recover_post_finalization_crash_with_hooks(root, staging_key, RecoveryFaultHooks::default())
}

#[doc(hidden)]
pub fn recover_post_finalization_crash_with_hooks(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
    hooks: RecoveryFaultHooks,
) -> Result<RecoveryOutcome, TransferError> {
    let coord_lock = root.acquire_coord_lock()?;
    let transfer_dir = match root.staging_dir().open_dir(staging_key) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(RecoveryOutcome::NoRecord),
        Err(e) => {
            return Err(TransferError::Io(format!(
                "open staging dir `{staging_key}` failed: {e}"
            )));
        }
    };

    let mut lock_opts = OpenOptions::new();
    lock_opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        lock_opts.mode(0o600);
    }
    let lock_file = transfer_dir
        .open_with(STAGING_LOCK_NAME, &lock_opts)
        .map_err(|e| TransferError::Io(format!("open staging lock `{staging_key}` failed: {e}")))?
        .into_std();
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(RecoveryOutcome::SkippedLiveTransfer),
        Err(TryLockError::Error(e)) => {
            return Err(TransferError::Io(format!(
                "check staging lock `{staging_key}` failed: {e}"
            )));
        }
    }
    drop(coord_lock);

    match transfer_dir.symlink_metadata(FINALIZE_RECORD_NAME) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            root.cleanup_owned_folder_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::CleanedAbandonedStaging);
        }
        Err(e) => {
            return Err(TransferError::Io(format!(
                "inspect finalize.cbor for `{staging_key}` failed: {e}"
            )));
        }
    }

    let stored = load_stored_record_bounded(&transfer_dir)?;
    let record = match stored {
        StoredFinalizationRecord::Folder(folder_rec) => {
            return recover_folder_record(root, staging_key, transfer_dir, lock_file, folder_rec, hooks);
        }
        StoredFinalizationRecord::SingleFile(single_rec) => single_rec,
    };

    match &record.phase {
        FinalizationPhase::Completed { final_name } => {
            let name = final_name.clone();
            root.cleanup_owned_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredCompleted { final_name: name });
        }
        FinalizationPhase::CompletedIdentityUncertain { final_name, reason } => {
            let (n, r) = (final_name.clone(), reason.clone());
            root.cleanup_owned_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredIdentityUncertain {
                final_name: n,
                reason: r,
            });
        }
        FinalizationPhase::PublishedContentUncertain { final_name, reason } => {
            let (n, r) = (final_name.clone(), reason.clone());
            root.cleanup_owned_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::RecoveredContentUncertain {
                final_name: n,
                reason: r,
            });
        }
        FinalizationPhase::Finalizing => {}
    }

    match transfer_dir.symlink_metadata(STAGED_PAYLOAD_NAME) {
        Ok(_) => {
            root.cleanup_owned_staging(staging_key, transfer_dir, lock_file)?;
            return Ok(RecoveryOutcome::CleanedAbandonedStaging);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(TransferError::Io(format!(
                "inspect payload.part for `{staging_key}` failed: {e}"
            )));
        }
    }

    let mut candidate = root.open_finalized_file_readonly(&record.attempted_name)?;
    let actual_evidence = file_evidence_from_handle(&candidate)?;
    let quality = verify_recovery_evidence(&record.staged_evidence, &actual_evidence)?;
    let (actual_len, actual_hash) = stream_blake3_file(&mut candidate)?;
    if actual_len != record.total_bytes || actual_hash != record.expected_bao_root {
        return Err(TransferError::Io(
            "finalized candidate length or BLAKE3 root mismatch during crash recovery".into(),
        ));
    }
    drop(candidate);

    let _ = root.sync_root_dir()?;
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
    persist_record_durable(&transfer_dir, &completed)?;
    if hooks.simulate_crash_after_phase_persist {
        return Err(TransferError::Io(
            "simulated second crash after persisting recovery phase".into(),
        ));
    }
    root.cleanup_owned_staging(staging_key, transfer_dir, lock_file)?;
    Ok(outcome)
}

/// Scan `.dropsite-staging/` on startup, isolating per-record errors so one corrupt entry never
/// prevents recovery or cleanup of sibling staging directories (`P1-11`, `P1-17`).
pub fn recover_all_finalizing(root: &ConfinedReceiveRoot) -> Result<RecoveryReport, TransferError> {
    let mut report = RecoveryReport::default();
    let entries = root
        .staging_dir()
        .entries()
        .map_err(|e| TransferError::Io(format!("read staging entries failed: {e}")))?;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                report.errors.push(("<entry>".into(), format!("read staging entry failed: {e}")));
                continue;
            }
        };
        let name = entry.file_name();
        let Some(key) = name.to_str() else { continue };
        if key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
            match recover_post_finalization_crash(root, key) {
                Ok(RecoveryOutcome::NoRecord) => {}
                Ok(outcome) => report.outcomes.push((key.to_owned(), outcome)),
                Err(err) => report.errors.push((key.to_owned(), err.to_string())),
            }
        }
    }
    Ok(report)
}
