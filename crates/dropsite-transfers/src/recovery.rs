use crate::confinement::{ConfinedReceiveRoot, STAGED_PAYLOAD_NAME};
use crate::durability::{
    FINALIZE_RECORD_NAME, FinalizationPhase, load_record_bounded, persist_record_durable,
    stream_blake3_file,
};
use crate::platform::{StagedFileEvidence, file_evidence_from_handle};
use crate::TransferError;

/// Strength of kernel identity verification during post-finalization crash recovery (`P1-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMatchQuality {
    /// Kernel `FileIdentity`, `size`, `nlink == 1`, `mtime`, AND `btime` (birth/creation time)
    /// all matched, ruling out accidental inode recycling across deletion.
    Strong,
    /// Kernel `FileIdentity`, `size`, `nlink == 1`, and `mtime` matched, but the filesystem did
    /// not expose birth/creation time (`btime_nanos == None`), so inode recycling cannot be ruled out.
    UncertainNoBirthTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    RecoveredCompleted { final_name: String },
    /// Candidate file matched identity/content, but filesystem lacked birth-time evidence to
    /// distinguish an original file from a recycled-inode replacement (`P1-08`).
    /// The finalized file is preserved untouched and surfaced honestly as uncertain.
    RecoveredIdentityUncertain { final_name: String, reason: String },
    /// Pre-commit abandoned staging directory (no rename occurred; M1.4 resume not yet active)
    /// was safely cleaned up (`P1-11`).
    CleanedAbandonedStaging,
    NoRecord,
}

/// Per-record isolated startup crash recovery report (`P1-11`): one failing entry never aborts
/// recovery of subsequent entries, and errors are explicitly surfaced rather than swallowed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub outcomes: Vec<(String, RecoveryOutcome)>,
    pub errors: Vec<(String, String)>,
}

/// Verify candidate file metadata against recorded pre-rename `StagedFileEvidence` (`P1-08`).
/// Rejects identity mismatches, hardlinked decoys (`nlink != 1`), size mismatches, modification
/// timestamp mismatches, and birth-time mismatches (defending against ext4/NTFS inode reuse!).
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
/// `P1-08`, `P1-11`).
pub fn recover_post_finalization_crash(
    root: &ConfinedReceiveRoot,
    staging_key: &str,
) -> Result<RecoveryOutcome, TransferError> {
    let Ok(transfer_dir) = root.staging_dir().open_dir(staging_key) else {
        return Ok(RecoveryOutcome::NoRecord);
    };

    // Case 1: No `finalize.cbor` exists -> interrupted strictly pre-finalization (M1.2 has no M1.4
    // resume yet), so clean up abandoned staging payload and reclaim disk space (`P1-11`).
    if transfer_dir.symlink_metadata(FINALIZE_RECORD_NAME).is_err() {
        drop(transfer_dir);
        root.cleanup_transfer_staging(staging_key)?;
        return Ok(RecoveryOutcome::CleanedAbandonedStaging);
    }

    let record = load_record_bounded(&transfer_dir)?;

    if let FinalizationPhase::Completed { final_name } = record.phase {
        drop(transfer_dir);
        let _ = root.cleanup_transfer_staging(staging_key);
        return Ok(RecoveryOutcome::RecoveredCompleted { final_name });
    }

    // Case 2: `Finalizing` record exists AND `payload.part` is STILL present -> atomic rename
    // never happened (strictly pre-commit abandonment in M1.2) -> clean up abandoned staging.
    if transfer_dir.symlink_metadata(STAGED_PAYLOAD_NAME).is_ok() {
        drop(transfer_dir);
        root.cleanup_transfer_staging(staging_key)?;
        return Ok(RecoveryOutcome::CleanedAbandonedStaging);
    }

    // Case 3: `payload.part` is gone -> rename may have committed! Verify exact candidate inside
    // pinned `root_dir` via `StagedFileEvidence` + incremental 64 KiB BLAKE3 hash.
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
    completed.phase = FinalizationPhase::Completed {
        final_name: record.attempted_name.clone(),
    };
    persist_record_durable(&transfer_dir, &completed)?;
    drop(transfer_dir);
    let _ = root.cleanup_transfer_staging(staging_key);

    match quality {
        IdentityMatchQuality::Strong => Ok(RecoveryOutcome::RecoveredCompleted {
            final_name: record.attempted_name,
        }),
        IdentityMatchQuality::UncertainNoBirthTime => Ok(RecoveryOutcome::RecoveredIdentityUncertain {
            final_name: record.attempted_name,
            reason: "filesystem lacks birth-time metadata to rule out inode recycling; file preserved".into(),
        }),
    }
}

/// Scan `.dropsite-staging/` on startup, isolating per-record errors so one corrupt entry never
/// prevents recovery or cleanup of sibling staging directories (`P1-11`).
pub fn recover_all_finalizing(root: &ConfinedReceiveRoot) -> Result<RecoveryReport, TransferError> {
    let mut report = RecoveryReport::default();
    let entries = root
        .staging_dir()
        .entries()
        .map_err(|e| TransferError::Io(format!("read staging entries failed: {e}")))?;
    for entry in entries.flatten() {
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
