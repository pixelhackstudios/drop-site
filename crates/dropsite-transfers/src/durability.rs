use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};

use crate::confinement::{
    ConfinedReceiveRoot, MAX_COLLISION_SUFFIXES, StagedTransfer, candidate_name,
};
use crate::platform::{
    DurabilityLevel, RenameOutcome, StagedFileEvidence, file_evidence_from_handle, sync_dir_handle,
    sync_file_durable,
};
use crate::TransferError;

pub(crate) const FINALIZE_RECORD_NAME: &str = "finalize.cbor";
const FINALIZE_TMP_NAME: &str = "finalize.tmp";
const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;
/// Hard upper bound for `finalize.cbor` journal decoding (`P1-11`).
pub const MAX_FINALIZE_RECORD_BYTES: usize = 8 * 1024;

pub use crate::folder_durability::FolderFinalizationRecord;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FinalizationPhase {
    Finalizing,
    Completed { final_name: String },
    /// Persisted recovery classification when identity/content matched without birth-time (`P1-10`).
    CompletedIdentityUncertain { final_name: String, reason: String },
    /// Persisted recovery classification when published root identity matched but tree diverged (`P1-10`).
    PublishedContentUncertain { final_name: String, reason: String },
}

/// Backward-compatible journal enum decoding both M1.2 single-file and M1.3 folder `finalize.cbor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredFinalizationRecord {
    Folder(FolderFinalizationRecord),
    SingleFile(FinalizationRecord),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinalizationRecord {
    pub staging_key: String,
    pub desired_name: String,
    pub attempted_name: String,
    pub staged_evidence: StagedFileEvidence,
    pub total_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub expected_bao_root: [u8; 32],
    pub phase: FinalizationPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalizeOutcome {
    DurablyCompleted {
        final_name: String,
        durability: DurabilityLevel,
        /// Non-fatal post-commit staging cleanup diagnostic (`P1-17`); `None` when cleanup succeeded.
        cleanup_error: Option<String>,
    },
    CancelledBeforeCommit,
    /// Atomic rename succeeded (commit point crossed!), but post-rename flush/directory sync or
    /// completion-record persistence failed. Finalized file and recovery record are preserved.
    FinalizedDurabilityUncertain {
        final_name: String,
        reason: String,
    },
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FinalizeFaultHooks {
    pub simulate_crash_after_rename: bool,
    pub simulate_post_rename_sync_failure: bool,
    pub simulate_post_rename_verify_failure: bool,
    pub pre_rename_delay_ms: u64,
    pub post_rename_delay_ms: u64,
}

/// Incrementally hash an open file from offset 0 using a fixed `64 KiB` buffer (never loads whole file into RAM).
pub fn stream_blake3_file(file: &mut File) -> Result<(u64, [u8; 32]), TransferError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| TransferError::Io(format!("seek before incremental hash failed: {e}")))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| TransferError::Io(format!("incremental hash read failed: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

/// Durably finalize a verified staged file with collision-safe `FinalizationRecord` persistence,
/// pre-commit cancellation check, pinned atomic no-clobber rename, and honest OS durability reporting.
pub fn finalize_transfer_durable(
    root: &ConfinedReceiveRoot, staged: StagedTransfer, desired_name: &str, total_bytes: u64,
    expected_bao_root: [u8; 32], cancel_flag: &AtomicBool,
) -> Result<FinalizeOutcome, TransferError> {
    finalize_transfer_durable_with_hooks(
        root, staged, desired_name, total_bytes, expected_bao_root, cancel_flag,
        FinalizeFaultHooks::default(),
    )
}

pub fn finalize_transfer_durable_with_hooks(
    root: &ConfinedReceiveRoot, staged: StagedTransfer, desired_name: &str, total_bytes: u64,
    expected_bao_root: [u8; 32], cancel_flag: &AtomicBool, hooks: FinalizeFaultHooks,
) -> Result<FinalizeOutcome, TransferError> {
    let StagedTransfer {
        staging_key,
        transfer_dir,
        payload_file,
        lock_file,
        _open_permit,
        _lock_permit,
    } = staged;

    sync_file_durable(&payload_file)?;
    let staged_evidence = file_evidence_from_handle(&payload_file)?;
    // Close payload handle before rename (required on Windows; harmless on Unix).
    drop(payload_file);
    drop(_open_permit);

    // Ensure staging_dir parent is synced before writing the pre-rename journal (`P1-11`).
    let _ = root.sync_staging_dir()?;
    let (mut attempt, mut cand) = root.probe_first_free_candidate(desired_name)?;

    loop {
        let mut record = FinalizationRecord {
            staging_key: staging_key.clone(),
            desired_name: desired_name.to_owned(),
            attempted_name: cand.clone(),
            staged_evidence: staged_evidence.clone(),
            total_bytes,
            expected_bao_root,
            phase: FinalizationPhase::Finalizing,
        };
        persist_record_durable(&transfer_dir, &record)?;

        if hooks.pre_rename_delay_ms > 0 {
            let end = Instant::now() + Duration::from_millis(hooks.pre_rename_delay_ms);
            while Instant::now() < end {
                if cancel_flag.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        // Pre-commit cancel boundary: safe to abort cleanly before rename syscall executes.
        // Propagate cleanup errors so cancellation is never reported without verified cleanup (`P1-17`).
        if cancel_flag.load(Ordering::SeqCst) {
            root.cleanup_owned_staging(&staging_key, transfer_dir, lock_file)?;
            drop(_lock_permit);
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        }

        match root.finalize_candidate_atomic(&transfer_dir, &cand, staged_evidence.identity) {
            Ok(RenameOutcome::AlreadyExists) => {
                attempt += 1;
                if attempt > MAX_COLLISION_SUFFIXES {
                    return Err(TransferError::Io(format!(
                        "exhausted {MAX_COLLISION_SUFFIXES} non-clobber candidates"
                    )));
                }
                cand = candidate_name(desired_name, attempt);
            }
            Err(TransferError::PostCommitFailure(reason)) => {
                // P1-14: Rename ALREADY succeeded on disk (commit boundary crossed!); preserve file & journal!
                return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                    final_name: cand,
                    reason,
                });
            }
            Err(e) => return Err(e),
            Ok(RenameOutcome::Renamed) => {
                // COMMIT BOUNDARY CROSSED: finalized file exists in receive_root. Never delete it!
                if hooks.simulate_post_rename_verify_failure {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated post-rename identity verification failure".into(),
                    });
                }
                if hooks.post_rename_delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(hooks.post_rename_delay_ms));
                }
                if hooks.simulate_crash_after_rename {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated crash immediately after atomic rename".into(),
                    });
                }

                let durability = if hooks.simulate_post_rename_sync_failure {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand, reason: "simulated post-rename directory sync failure".into(),
                    });
                } else {
                    match sync_all_post_rename(root, &transfer_dir) {
                        Ok(d) => d,
                        Err(e) => return Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name: cand, reason: e.to_string() }),
                    }
                };
                record.phase = FinalizationPhase::Completed { final_name: cand.clone() };
                if let Err(e) = persist_record_durable(&transfer_dir, &record) {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name: cand, reason: e.to_string() });
                }
                let cleanup_error = root
                    .cleanup_owned_staging(&staging_key, transfer_dir, lock_file)
                    .err()
                    .map(|e| e.to_string());
                drop(_lock_permit);
                return Ok(FinalizeOutcome::DurablyCompleted { final_name: cand, durability, cleanup_error });
            }
        }
    }
}

fn sync_all_post_rename(
    root: &ConfinedReceiveRoot,
    transfer_dir: &Dir,
) -> Result<DurabilityLevel, TransferError> {
    let d1 = root.sync_root_dir()?;
    let d2 = sync_dir_handle(transfer_dir)?;
    let d3 = root.sync_staging_dir()?;
    if d1 == DurabilityLevel::FullDirectoryAndFileSync
        && d2 == DurabilityLevel::FullDirectoryAndFileSync
        && d3 == DurabilityLevel::FullDirectoryAndFileSync
    {
        Ok(DurabilityLevel::FullDirectoryAndFileSync)
    } else {
        Ok(DurabilityLevel::FileFlushedDirectorySyncUnavailable)
    }
}

pub(crate) fn persist_record_durable<T: Serialize>(
    dir: &Dir,
    record: &T,
) -> Result<(), TransferError> {
    let mut encoded = Vec::new();
    ciborium::into_writer(record, &mut encoded)
        .map_err(|e| TransferError::Io(format!("encode finalization record failed: {e}")))?;
    let _ = dir.remove_file(FINALIZE_TMP_NAME);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp = dir
        .open_with(FINALIZE_TMP_NAME, &opts)
        .map_err(|e| TransferError::Io(format!("create finalize.tmp failed: {e}")))?
        .into_std();
    tmp.write_all(&encoded)
        .map_err(|e| TransferError::Io(format!("write finalize.tmp failed: {e}")))?;
    sync_file_durable(&tmp)?;
    drop(tmp);
    dir.rename(FINALIZE_TMP_NAME, dir, FINALIZE_RECORD_NAME)
        .map_err(|e| TransferError::Io(format!("atomic replace finalize.cbor failed: {e}")))?;
    let _ = sync_dir_handle(dir)?;
    Ok(())
}

/// Bounded journal loader refusing records exceeding `MAX_FINALIZE_RECORD_BYTES` (`P1-11`).
pub(crate) fn load_stored_record_bounded(dir: &Dir) -> Result<StoredFinalizationRecord, TransferError> {
    let f = dir
        .open(FINALIZE_RECORD_NAME)
        .map_err(|e| TransferError::Io(format!("open finalize.cbor failed: {e}")))?
        .into_std();
    let mut bytes = Vec::new();
    f.take((MAX_FINALIZE_RECORD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| TransferError::Io(format!("read finalize.cbor failed: {e}")))?;
    if bytes.len() > MAX_FINALIZE_RECORD_BYTES {
        return Err(TransferError::Io(format!(
            "finalize.cbor exceeds maximum bounded size ({MAX_FINALIZE_RECORD_BYTES} bytes)"
        )));
    }
    if let Ok(folder) = ciborium::from_reader::<FolderFinalizationRecord, _>(bytes.as_slice()) {
        return Ok(StoredFinalizationRecord::Folder(folder));
    }
    let single = ciborium::from_reader::<FinalizationRecord, _>(bytes.as_slice())
        .map_err(|e| TransferError::Io(format!("decode finalize.cbor failed: {e}")))?;
    Ok(StoredFinalizationRecord::SingleFile(single))
}
