use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};

use crate::TransferError;
use crate::confinement::{
    ConfinedReceiveRoot, MAX_COLLISION_SUFFIXES, StagedTransfer, candidate_name,
};
use crate::platform::{
    DurabilityLevel, RenameOutcome, StagedFileEvidence, combine_durability,
    file_evidence_from_handle, open_child_file_create_new_nofollow, open_child_file_nofollow,
    sync_dir_handle, sync_file_durable_level,
};
use crate::staging_lock::CleanupFaultHooks;

pub(crate) const FINALIZE_RECORD_NAME: &str = "finalize.cbor";
pub(crate) const FINALIZE_TMP_NAME: &str = "finalize.tmp";
pub(crate) const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;
/// Hard upper bound for `finalize.cbor` journal decoding (`P1-11`).
pub const MAX_FINALIZE_RECORD_BYTES: usize = 8 * 1024;

pub use crate::folder_journal::FolderFinalizationRecord;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FinalizationPhase {
    Finalizing,
    /// Persistent pre-commit abandonment classification written durably BEFORE deleting staged
    /// payload artifacts so a crash mid-cleanup never misroutes recovery post-commit (`P1-04`).
    AbortingPreCommit,
    Completed {
        final_name: String,
    },
    CompletedIdentityUncertain {
        final_name: String,
        reason: String,
    },
    PublishedContentUncertain {
        final_name: String,
        reason: String,
    },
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
    FinalizedDurabilityUncertain {
        final_name: String,
        reason: String,
    },
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FinalizeFaultHooks {
    #[doc(hidden)]
    pub simulate_crash_before_rename: bool,
    pub simulate_crash_after_rename: bool,
    #[doc(hidden)]
    pub simulate_panic_before_rename: bool,
    #[doc(hidden)]
    pub simulate_panic_after_rename: bool,
    pub simulate_post_rename_sync_failure: bool,
    pub simulate_post_rename_verify_failure: bool,
    pub pre_rename_delay_ms: u64,
    pub post_rename_delay_ms: u64,
    #[doc(hidden)]
    pub pre_commit_cleanup_hooks: CleanupFaultHooks,
    #[doc(hidden)]
    pub force_durability_override: Option<DurabilityLevel>,
    #[doc(hidden)]
    pub simulate_journal_file_sync_durability: Option<DurabilityLevel>,
    #[doc(hidden)]
    pub simulate_journal_dir_sync_durability: Option<DurabilityLevel>,
    #[doc(hidden)]
    pub simulate_crash_after_completed_journal_replace: bool,
}

/// Incrementally hash an open file from offset 0 using a caller-owned scratch buffer.
pub(crate) fn stream_blake3_file_with_buf(
    file: &mut File,
    buf: &mut [u8],
) -> Result<(u64, [u8; 32]), TransferError> {
    stream_blake3_file_checked(file, buf, u64::MAX, || false)
}

pub(crate) fn stream_blake3_file_checked(
    file: &mut File,
    buf: &mut [u8],
    max_bytes: u64,
    is_cancelled: impl Fn() -> bool,
) -> Result<(u64, [u8; 32]), TransferError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| TransferError::Io(format!("seek before incremental hash failed: {e}")))?;
    let mut hasher = blake3::Hasher::new();
    let mut total = 0u64;
    loop {
        if is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        let n = file
            .read(buf)
            .map_err(|e| TransferError::Io(format!("incremental hash read failed: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(TransferError::SourceMutated(
                "file grew during hashing".into(),
            ));
        }
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

/// Incrementally hash an open file from offset 0 using a fixed `64 KiB` buffer.
pub fn stream_blake3_file(file: &mut File) -> Result<(u64, [u8; 32]), TransferError> {
    let mut buf = vec![0u8; STREAM_HASH_BUF_BYTES];
    stream_blake3_file_with_buf(file, &mut buf)
}

/// Durably finalize a verified staged file combining all file and directory durability levels.
pub fn finalize_transfer_durable(
    root: &ConfinedReceiveRoot,
    staged: StagedTransfer,
    desired_name: &str,
    total_bytes: u64,
    expected_bao_root: [u8; 32],
    cancel_flag: &AtomicBool,
) -> Result<FinalizeOutcome, TransferError> {
    finalize_transfer_durable_with_hooks(
        root,
        staged,
        desired_name,
        total_bytes,
        expected_bao_root,
        cancel_flag,
        FinalizeFaultHooks::default(),
    )
}

pub fn finalize_transfer_durable_with_hooks(
    root: &ConfinedReceiveRoot,
    staged: StagedTransfer,
    desired_name: &str,
    total_bytes: u64,
    expected_bao_root: [u8; 32],
    cancel_flag: &AtomicBool,
    hooks: FinalizeFaultHooks,
) -> Result<FinalizeOutcome, TransferError> {
    finalize_transfer_durable_guarded(
        root,
        staged,
        desired_name,
        total_bytes,
        expected_bao_root,
        cancel_flag,
        hooks,
        &|rename| {
            rename();
            true
        },
    )
}

/// Decides, at the instant of publication, whether the atomic rename may run.
/// It calls `rename` at most once, while holding the authorization it checks,
/// and returns whether that authorization held. `rename` itself declines when
/// the transfer was cancelled meanwhile; either refusal aborts before commit.
pub type CommitGuard<'a> = &'a dyn Fn(&mut dyn FnMut()) -> bool;

/// `finalize_transfer_durable_with_hooks`, with the atomic rename run inside
/// `commit_guard`. A refusal is handled as a cancellation before commit.
#[allow(clippy::too_many_arguments)]
pub fn finalize_transfer_durable_guarded(
    root: &ConfinedReceiveRoot,
    staged: StagedTransfer,
    desired_name: &str,
    total_bytes: u64,
    expected_bao_root: [u8; 32],
    cancel_flag: &AtomicBool,
    hooks: FinalizeFaultHooks,
    commit_guard: CommitGuard<'_>,
) -> Result<FinalizeOutcome, TransferError> {
    let StagedTransfer {
        staging_key,
        transfer_dir,
        payload_file,
        lock_file,
        _open_permit,
        _lock_permit,
    } = staged;

    let mut pre_dur = sync_file_durable_level(&payload_file)?;
    let staged_evidence = file_evidence_from_handle(&payload_file)?;
    drop((payload_file, _open_permit));

    pre_dur = combine_durability(pre_dur, root.sync_staging_dir()?);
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
        let rec_dur = persist_record_durable(&transfer_dir, &record)?;
        pre_dur = combine_durability(pre_dur, rec_dur);

        if hooks.pre_rename_delay_ms > 0 {
            let end = Instant::now() + Duration::from_millis(hooks.pre_rename_delay_ms);
            while Instant::now() < end {
                if cancel_flag.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        // Cancellation is checked again inside the guard: the guard may wait
        // for its lock, and a cancel that lands meanwhile precedes the commit.
        let mut renamed = None;
        let authorized = !cancel_flag.load(Ordering::SeqCst)
            && commit_guard(&mut || {
                if cancel_flag.load(Ordering::SeqCst) {
                    return;
                }
                renamed = Some(root.finalize_candidate_atomic(
                    &transfer_dir,
                    &cand,
                    staged_evidence.identity,
                ));
            });
        if !authorized || renamed.is_none() {
            record.phase = FinalizationPhase::AbortingPreCommit;
            let _ = persist_record_durable(&transfer_dir, &record)?;
            root.cleanup_owned_staging_with_hooks(
                &staging_key,
                transfer_dir,
                lock_file,
                hooks.pre_commit_cleanup_hooks,
            )
            .map_err(|e| TransferError::PreCommitFailure(e.to_string()))?;
            drop(_lock_permit);
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        }

        let renamed = renamed.ok_or_else(|| {
            TransferError::PreCommitFailure("commit guard authorized without renaming".into())
        })?;
        match renamed {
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
                if hooks.simulate_post_rename_sync_failure {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated post-rename directory sync failure".into(),
                    });
                }
                let post_dur = match sync_all_post_rename(root, &transfer_dir) {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                            final_name: cand,
                            reason: e.to_string(),
                        });
                    }
                };
                let mut durability = combine_durability(pre_dur, post_dur);
                record.phase = FinalizationPhase::Completed {
                    final_name: cand.clone(),
                };
                let comp_dur = match persist_record_durable(&transfer_dir, &record) {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                            final_name: cand,
                            reason: e.to_string(),
                        });
                    }
                };
                durability = combine_durability(durability, comp_dur);
                if let Some(forced) = hooks.force_durability_override {
                    durability = combine_durability(durability, forced);
                }
                let cleanup_error = root
                    .cleanup_owned_staging(&staging_key, transfer_dir, lock_file)
                    .err()
                    .map(|e| e.to_string());
                drop(_lock_permit);
                return Ok(FinalizeOutcome::DurablyCompleted {
                    final_name: cand,
                    durability,
                    cleanup_error,
                });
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
    Ok(combine_durability(combine_durability(d1, d2), d3))
}

pub(crate) fn persist_record_durable<T: Serialize>(
    dir: &Dir,
    record: &T,
) -> Result<DurabilityLevel, TransferError> {
    let mut encoded = Vec::new();
    ciborium::into_writer(record, &mut encoded)
        .map_err(|e| TransferError::Io(format!("encode finalization record failed: {e}")))?;
    let _ = dir.remove_file(FINALIZE_TMP_NAME);
    let (mut tmp, _) = open_child_file_create_new_nofollow(dir, FINALIZE_TMP_NAME, None)
        .map_err(|e| TransferError::Io(format!("create finalize.tmp failed: {e}")))?;
    tmp.write_all(&encoded)
        .map_err(|e| TransferError::Io(format!("write finalize.tmp failed: {e}")))?;
    let d_file = sync_file_durable_level(&tmp)?;
    drop(tmp);
    dir.rename(FINALIZE_TMP_NAME, dir, FINALIZE_RECORD_NAME)
        .map_err(|e| TransferError::Io(format!("atomic replace finalize.cbor failed: {e}")))?;
    let d_dir = sync_dir_handle(dir)?;
    Ok(combine_durability(d_file, d_dir))
}

/// Bounded, no-follow journal loader refusing records exceeding `MAX_FINALIZE_RECORD_BYTES`.
pub(crate) fn load_stored_record_bounded(
    dir: &Dir,
) -> Result<StoredFinalizationRecord, TransferError> {
    let (f, _) = open_child_file_nofollow(dir, FINALIZE_RECORD_NAME, None, false)
        .map_err(|e| TransferError::Io(format!("open finalize.cbor failed: {e}")))?;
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
