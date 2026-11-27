use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};

use crate::confinement::{
    ConfinedReceiveRoot, MAX_COLLISION_SUFFIXES, STAGED_PAYLOAD_NAME, StagedTransfer,
    candidate_name,
};
use crate::platform::{RenameOutcome, file_identity_from_handle, sync_dir_handle, sync_file_durable};
use crate::{FileIdentity, TransferError};

const FINALIZE_RECORD_NAME: &str = "finalize.cbor";
const FINALIZE_TMP_NAME: &str = "finalize.tmp";
const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FinalizationPhase {
    Finalizing,
    Completed { final_name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinalizationRecord {
    pub transfer_id_hex: String,
    pub desired_name: String,
    pub attempted_name: String,
    pub staged_file_identity: FileIdentity,
    pub total_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub expected_bao_root: [u8; 32],
    pub phase: FinalizationPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalizeOutcome {
    DurablyCompleted { final_name: String },
    CancelledBeforeCommit,
    /// Atomic rename succeeded (commit point crossed!), but post-rename directory sync or
    /// completion-record persistence failed. Finalized file and recovery record are preserved.
    FinalizedDurabilityUncertain { final_name: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    RecoveredCompleted { final_name: String },
    StagedStillPresent,
    NoRecord,
}

/// Fault-injection hooks strictly for automated crash-recovery & post-rename durability tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct FinalizeFaultHooks {
    pub simulate_crash_after_rename: bool,
    pub simulate_post_rename_sync_failure: bool,
}

/// Incrementally hash an open file from offset 0 using a fixed `64 KiB` buffer (never loads whole file into RAM).
pub fn stream_blake3_file(file: &mut File) -> Result<(u64, [u8; 32]), TransferError> {
    use std::io::{Seek, SeekFrom};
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
/// pre-commit cancellation check, atomic no-clobber rename, and two-directory synchronization.
pub fn finalize_transfer_durable(
    root: &ConfinedReceiveRoot,
    staged: StagedTransfer,
    desired_name: &str,
    total_bytes: u64,
    expected_bao_root: [u8; 32],
    cancel_flag: &AtomicBool,
) -> Result<FinalizeOutcome, TransferError> {
    finalize_transfer_durable_with_hooks(
        root, staged, desired_name, total_bytes, expected_bao_root, cancel_flag, FinalizeFaultHooks::default(),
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
    let StagedTransfer {
        transfer_id_hex,
        transfer_dir,
        payload_file,
        _open_permit,
    } = staged;

    sync_file_durable(&payload_file)?;
    let staged_id = file_identity_from_handle(&payload_file)?;
    // Close payload handle before rename (required on Windows; harmless on Unix).
    drop(payload_file);
    drop(_open_permit);

    let (mut attempt, mut cand) = root.probe_first_free_candidate(desired_name)?;

    loop {
        let mut record = FinalizationRecord {
            transfer_id_hex: transfer_id_hex.clone(),
            desired_name: desired_name.to_owned(),
            attempted_name: cand.clone(),
            staged_file_identity: staged_id,
            total_bytes,
            expected_bao_root,
            phase: FinalizationPhase::Finalizing,
        };
        persist_record_durable(&transfer_dir, &record)?;

        // Pre-commit cancel boundary: safe to abort cleanly before rename syscall executes.
        if cancel_flag.load(Ordering::SeqCst) {
            drop(transfer_dir);
            let _ = root.cleanup_transfer_staging(&transfer_id_hex);
            return Ok(FinalizeOutcome::CancelledBeforeCommit);
        }

        match root.finalize_candidate_atomic(&transfer_id_hex, &cand, staged_id)? {
            RenameOutcome::AlreadyExists => {
                attempt += 1;
                if attempt > MAX_COLLISION_SUFFIXES {
                    return Err(TransferError::Io(format!(
                        "exhausted {MAX_COLLISION_SUFFIXES} non-clobber candidates"
                    )));
                }
                cand = candidate_name(desired_name, attempt);
            }
            RenameOutcome::Renamed => {
                // COMMIT BOUNDARY CROSSED: finalized file exists in receive_root. Never delete it!
                if hooks.simulate_crash_after_rename {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: "simulated crash immediately after atomic rename".into(),
                    });
                }

                let post_sync = if hooks.simulate_post_rename_sync_failure {
                    Err(TransferError::Io("simulated post-rename directory sync failure".into()))
                } else {
                    root.sync_root_dir()
                        .and_then(|()| sync_dir_handle(&transfer_dir))
                        .and_then(|()| root.sync_staging_dir())
                };
                if let Err(e) = post_sync {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain {
                        final_name: cand,
                        reason: e.to_string(),
                    });
                }

                record.phase = FinalizationPhase::Completed { final_name: cand.clone() };
                if let Err(e) = persist_record_durable(&transfer_dir, &record) {
                    return Ok(FinalizeOutcome::FinalizedDurabilityUncertain { final_name: cand, reason: e.to_string() });
                }

                drop(transfer_dir);
                let _ = root.cleanup_transfer_staging(&transfer_id_hex);
                return Ok(FinalizeOutcome::DurablyCompleted { final_name: cand });
            }
        }
    }
}

/// Recover a transfer interrupted in `FinalizationPhase::Finalizing` (`INV-FS-04`).
/// Verifies BOTH kernel `FileIdentity` (preventing false matches against unrelated decoy files
/// with identical name/content) AND incremental 64 KiB streaming BLAKE3 hash + exact length.
pub fn recover_post_finalization_crash(
    root: &ConfinedReceiveRoot,
    transfer_id_hex: &str,
) -> Result<RecoveryOutcome, TransferError> {
    let Ok(transfer_dir) = root.staging_dir().open_dir(transfer_id_hex) else {
        return Ok(RecoveryOutcome::NoRecord);
    };
    let Ok(record) = load_record(&transfer_dir) else {
        return Ok(RecoveryOutcome::NoRecord);
    };

    if let FinalizationPhase::Completed { final_name } = record.phase {
        drop(transfer_dir);
        let _ = root.cleanup_transfer_staging(transfer_id_hex);
        return Ok(RecoveryOutcome::RecoveredCompleted { final_name });
    }

    if transfer_dir.symlink_metadata(STAGED_PAYLOAD_NAME).is_ok() {
        return Ok(RecoveryOutcome::StagedStillPresent);
    }

    // Staged file is gone -> verify exact attempted_name via pinned root_dir + FileIdentity + streaming hash.
    let mut candidate = root.open_finalized_file_readonly(&record.attempted_name)?;
    let actual_id = file_identity_from_handle(&candidate)?;
    if actual_id != record.staged_file_identity {
        return Err(TransferError::Io(
            "finalized candidate FileIdentity mismatch (refusing unrelated file match)".into(),
        ));
    }
    let (actual_len, actual_hash) = stream_blake3_file(&mut candidate)?;
    if actual_len != record.total_bytes || actual_hash != record.expected_bao_root {
        return Err(TransferError::Io(
            "finalized candidate length or BLAKE3 root mismatch during crash recovery".into(),
        ));
    }
    drop(candidate);

    // Ensure receive directory metadata is synced (covers crash between rename and sync_dir).
    root.sync_root_dir()?;
    let mut completed = record.clone();
    completed.phase = FinalizationPhase::Completed {
        final_name: record.attempted_name.clone(),
    };
    persist_record_durable(&transfer_dir, &completed)?;
    drop(transfer_dir);
    let _ = root.cleanup_transfer_staging(transfer_id_hex);
    Ok(RecoveryOutcome::RecoveredCompleted {
        final_name: record.attempted_name,
    })
}

/// Scan `.dropsite-staging/` on startup and recover any post-finalization crash records.
pub fn recover_all_finalizing(
    root: &ConfinedReceiveRoot,
) -> Result<Vec<(String, RecoveryOutcome)>, TransferError> {
    let mut results = Vec::new();
    let entries = root
        .staging_dir()
        .entries()
        .map_err(|e| TransferError::Io(format!("read staging entries failed: {e}")))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(tid) = name.to_str() else { continue };
        if tid.len() == 32 && tid.bytes().all(|b| b.is_ascii_hexdigit()) {
            let outcome = recover_post_finalization_crash(root, tid)?;
            if outcome != RecoveryOutcome::NoRecord {
                results.push((tid.to_owned(), outcome));
            }
        }
    }
    Ok(results)
}

fn persist_record_durable(dir: &Dir, record: &FinalizationRecord) -> Result<(), TransferError> {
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
    sync_dir_handle(dir)?;
    Ok(())
}

fn load_record(dir: &Dir) -> Result<FinalizationRecord, TransferError> {
    let mut f = dir
        .open(FINALIZE_RECORD_NAME)
        .map_err(|e| TransferError::Io(format!("open finalize.cbor failed: {e}")))?
        .into_std();
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)
        .map_err(|e| TransferError::Io(format!("read finalize.cbor failed: {e}")))?;
    ciborium::from_reader(bytes.as_slice())
        .map_err(|e| TransferError::Io(format!("decode finalize.cbor failed: {e}")))
}
