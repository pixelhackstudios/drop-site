//! Confined, durable single-file Bao proof checkpoints.

use std::fs::File;
use std::fs::TryLockError;
use std::io::{Read, Write};
use std::ops::Deref;

use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::valid_ranges;
use bao_tree::{BaoTree, ChunkNum, ChunkRanges};
use cap_std::fs::Dir;
use dropsite_identity::TrustGeneration;
use dropsite_protocol::file_resume::{
    FileResumeCommitment, MissingFileRange, validate_file_resume_ranges,
};
use dropsite_protocol::{decode_canonical_bounded, encode_cde_bounded};
use serde::{Deserialize, Serialize};

use crate::platform::{
    DurabilityLevel, OpenRwOutcome, combine_durability, open_child_dir_nofollow,
    open_child_file_create_new_nofollow, open_child_file_nofollow, open_child_file_rw_nofollow,
    sync_dir_handle, sync_file_durable_level, verify_staging_dir_security,
};
use crate::{
    BAO_BLOCK_SIZE, ConfinedReceiveRoot, OpenFilePermit, ResourceBudgetManager,
    RetainedStagingPermit, StagedTransfer, StagingSpacePermit, TransferError, ValidatedFileName,
    expected_outboard_bytes,
};

pub const RESUME_PROOF_NAME: &str = "proof.part";
pub const RESUME_RECORD_NAME: &str = "resume.cbor";
pub(crate) const RESUME_TEMP_NAME: &str = "resume.tmp";
const MAX_RESUME_RECORD_BYTES: usize = 2048;
const GROUP_BYTES: u64 = 16 * 1024;
const MAX_REUSABLE_ISLANDS: usize = 31;
pub const MAX_RESUME_RECORDS_PER_PROFILE: usize = 8;
pub const MAX_RESUME_RECORDS_PER_PEER: usize = 2;
/// Stage directory, liveness lock, payload, proof, resume record and temp,
/// finalization record and temp.
pub const RESUME_STAGING_OVERHEAD_INODES: u64 = 8;

pub fn resume_staging_charge(total_bytes: u64) -> Result<u64, TransferError> {
    total_bytes
        .checked_add(expected_outboard_bytes(total_bytes))
        .and_then(|sum| sum.checked_add(2 * MAX_RESUME_RECORD_BYTES as u64))
        .ok_or_else(|| TransferError::BudgetExceeded("resume staging charge overflow".into()))
}

/// Local receiver authority. The durable ID alone does not grant retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleFileResumeCheckpoint {
    pub staging_key: String,
    pub commitment: FileResumeCommitment,
    pub peer_trust_generation: TrustGeneration,
    /// Only bytes covered by a completed payload/proof/record sync are candidates for reuse.
    pub checkpointed_prefix: u64,
    pub accepted_at_unix: u64,
}

/// Keeps the proof handle charged for its complete lifetime.
pub struct ResumeProofFile {
    file: File,
    _permit: OpenFilePermit,
}

/// Exclusive dormant-stage owner. Dropping this releases the kernel lock and
/// quota; Core must retain it until retry, discard, or shutdown.
pub struct RetainedResumeClaim {
    pub record: SingleFileResumeCheckpoint,
    _transfer_dir: Dir,
    _lock_file: File,
    _dir_permit: OpenFilePermit,
    _lock_permit: OpenFilePermit,
    _storage_permit: ResumeStoragePermit,
}

enum ResumeStoragePermit {
    Live(StagingSpacePermit),
    Restored(RetainedStagingPermit),
}

/// An exclusively owned retained stage promoted to an active retry. Its
/// existing disk quota is transferred, not reserved a second time.
pub struct ActiveResumeClaim {
    pub record: SingleFileResumeCheckpoint,
    pub staged: StagedTransfer,
    pub proof: ResumeProofFile,
    _dir_permit: OpenFilePermit,
    _storage_permit: StagingSpacePermit,
}

impl ActiveResumeClaim {
    pub fn into_parts(
        self,
    ) -> (
        StagedTransfer,
        ResumeProofFile,
        SingleFileResumeCheckpoint,
        StagingSpacePermit,
    ) {
        (self.staged, self.proof, self.record, self._storage_permit)
    }
}

impl RetainedResumeClaim {
    /// Keep the active reservation and exclusive lock across a live interruption.
    /// The reservation still covers space for bytes that have not arrived.
    pub fn retain_live(
        staged: StagedTransfer,
        record: SingleFileResumeCheckpoint,
        dir_permit: OpenFilePermit,
        storage: StagingSpacePermit,
    ) -> Self {
        let (payload, payload_permit, handle) = staged.into_streaming_parts();
        drop((payload, payload_permit));
        Self {
            record,
            _transfer_dir: handle.transfer_dir,
            _lock_file: handle.lock_file,
            _dir_permit: dir_permit,
            _lock_permit: handle._lock_permit,
            _storage_permit: ResumeStoragePermit::Live(storage),
        }
    }

    /// A failed promotion returns the claim with its lock and reservation intact.
    pub fn into_active(
        self,
        budgets: &ResourceBudgetManager,
    ) -> Result<ActiveResumeClaim, Box<(Self, TransferError)>> {
        let opened = (|| {
            let payload_permit = budgets.try_acquire_open_file()?;
            let payload = match open_child_file_rw_nofollow(
                &self._transfer_dir,
                crate::STAGED_PAYLOAD_NAME,
                false,
                None,
            )? {
                OpenRwOutcome::Opened(file) => file,
                _ => return Err(TransferError::Io("retained resume payload missing".into())),
            };
            let proof_permit = budgets.try_acquire_open_file()?;
            let proof = match open_child_file_rw_nofollow(
                &self._transfer_dir,
                RESUME_PROOF_NAME,
                false,
                None,
            )? {
                OpenRwOutcome::Opened(file) => file,
                _ => return Err(TransferError::Io("retained resume proof missing".into())),
            };
            Ok((payload, payload_permit, proof, proof_permit))
        })();
        let (payload, payload_permit, proof, proof_permit) = match opened {
            Ok(handles) => handles,
            Err(error) => return Err(Box::new((self, error))),
        };
        let Self {
            record,
            _transfer_dir: transfer_dir,
            _lock_file: lock_file,
            _dir_permit: dir_permit,
            _lock_permit: lock_permit,
            _storage_permit: storage_permit,
        } = self;
        Ok(ActiveResumeClaim {
            staged: StagedTransfer {
                staging_key: record.staging_key.clone(),
                transfer_dir,
                payload_file: payload,
                lock_file,
                _open_permit: payload_permit,
                _lock_permit: lock_permit,
            },
            proof: ResumeProofFile {
                file: proof,
                _permit: proof_permit,
            },
            record,
            _dir_permit: dir_permit,
            _storage_permit: match storage_permit {
                ResumeStoragePermit::Live(permit) => permit,
                ResumeStoragePermit::Restored(permit) => permit.activate(),
            },
        })
    }

    /// Delete an ineligible or expired stage while its exclusive lock is held.
    /// A cleanup error must be surfaced by Core before it accepts new work.
    pub fn discard(self, root: &ConfinedReceiveRoot) -> Result<(), TransferError> {
        let key = self.record.staging_key.clone();
        let Self {
            record: _,
            _transfer_dir: transfer_dir,
            _lock_file: lock_file,
            _dir_permit,
            _lock_permit,
            _storage_permit,
        } = self;
        let result = root.cleanup_owned_staging(&key, transfer_dir, lock_file);
        drop((_dir_permit, _lock_permit, _storage_permit));
        result
    }
}

/// Atomically claim a recovered stage under its liveness lock and charge the
/// already allocated capacity. The caller still must check trust generation,
/// expiry, original receiver identity, and per-peer/profile count limits.
pub fn claim_retained_single_file_resume(
    root: &ConfinedReceiveRoot,
    key: &str,
    budgets: &ResourceBudgetManager,
) -> Result<RetainedResumeClaim, TransferError> {
    crate::confinement::validate_staging_key(key)?;
    let _coord_permit = budgets.try_acquire_open_file()?;
    let coord = root.acquire_coord_lock()?;
    let dir_permit = budgets.try_acquire_open_file()?;
    let (transfer_dir, _) =
        open_child_dir_nofollow(root.staging_dir(), key, Some(root.staging_identity()))?;
    verify_staging_dir_security(&transfer_dir)?;
    let lock_permit = budgets.try_acquire_open_file()?;
    let lock_file = match open_child_file_rw_nofollow(
        &transfer_dir,
        crate::STAGING_LOCK_NAME,
        false,
        Some(root.staging_identity()),
    )? {
        OpenRwOutcome::Opened(file) => file,
        OpenRwOutcome::NotFound => {
            return Err(TransferError::Io("resume staging lock missing".into()));
        }
        OpenRwOutcome::AlreadyExists => unreachable!("existing-open cannot create"),
    };
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(TransferError::Io("resume stage already owned".into()));
        }
        Err(TryLockError::Error(err)) => {
            return Err(TransferError::Io(format!(
                "lock resume stage failed: {err}"
            )));
        }
    }
    drop(coord);
    let record = load_single_file_resume_checkpoint(&transfer_dir, budgets)?;
    if record.staging_key != key {
        return Err(TransferError::Io(
            "resume record staging identity mismatch".into(),
        ));
    }
    let _ = verify_single_file_resume_checkpoint(&transfer_dir, &record, budgets)?;
    let storage_permit = budgets.try_restore_staging_reservation(
        resume_staging_charge(record.commitment.total_bytes)?,
        RESUME_STAGING_OVERHEAD_INODES,
    )?;
    Ok(RetainedResumeClaim {
        record,
        _transfer_dir: transfer_dir,
        _lock_file: lock_file,
        _dir_permit: dir_permit,
        _lock_permit: lock_permit,
        _storage_permit: ResumeStoragePermit::Restored(storage_permit),
    })
}

impl Deref for ResumeProofFile {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        &self.file
    }
}

impl SingleFileResumeCheckpoint {
    fn validate(&self) -> Result<(), TransferError> {
        crate::confinement::validate_staging_key(&self.staging_key)?;
        ValidatedFileName::parse(&self.commitment.file_name)?;
        let size = self.commitment.total_bytes;
        if self.checkpointed_prefix > size
            || (self.checkpointed_prefix != size
                && !self.checkpointed_prefix.is_multiple_of(GROUP_BYTES))
        {
            return Err(TransferError::Io("invalid resume checkpoint prefix".into()));
        }
        Ok(())
    }
}

/// Add a fixed-size sparse Bao proof file and a durable zero-prefix record to a newly
/// created, exclusively locked staging directory. The caller owns cleanup on failure.
pub fn initialize_single_file_resume(
    staged: &StagedTransfer,
    record: &SingleFileResumeCheckpoint,
    proof_permit: OpenFilePermit,
    budgets: &ResourceBudgetManager,
) -> Result<ResumeProofFile, TransferError> {
    record.validate()?;
    if record.staging_key != staged.staging_key || record.checkpointed_prefix != 0 {
        return Err(TransferError::Io(
            "resume stage identity or initial prefix mismatch".into(),
        ));
    }
    let (proof, _) =
        open_child_file_create_new_nofollow(&staged.transfer_dir, RESUME_PROOF_NAME, None)?;
    proof
        .set_len(expected_outboard_bytes(record.commitment.total_bytes))
        .map_err(|e| TransferError::Io(format!("allocate resume proof failed: {e}")))?;
    persist_single_file_resume_checkpoint(
        &staged.transfer_dir,
        &staged.payload_file,
        &proof,
        record,
        budgets,
    )?;
    Ok(ResumeProofFile {
        file: proof,
        _permit: proof_permit,
    })
}

/// Persist in the only safe order: verified payload, proof, temporary record, atomic
/// replacement, then containing-directory synchronization.
pub fn persist_single_file_resume_checkpoint(
    transfer_dir: &Dir,
    payload: &File,
    proof: &File,
    record: &SingleFileResumeCheckpoint,
    budgets: &ResourceBudgetManager,
) -> Result<DurabilityLevel, TransferError> {
    record.validate()?;
    let encoded = encode_cde_bounded(record, MAX_RESUME_RECORD_BYTES)?;
    let payload_durability = sync_file_durable_level(payload)?;
    let proof_durability = sync_file_durable_level(proof)?;
    let _ = transfer_dir.remove_file(RESUME_TEMP_NAME);
    let _temp_permit = budgets.try_acquire_open_file()?;
    let (mut temp, _) = open_child_file_create_new_nofollow(transfer_dir, RESUME_TEMP_NAME, None)?;
    temp.write_all(&encoded)
        .map_err(|e| TransferError::Io(format!("write resume record failed: {e}")))?;
    let record_durability = sync_file_durable_level(&temp)?;
    drop(temp);
    transfer_dir
        .rename(RESUME_TEMP_NAME, transfer_dir, RESUME_RECORD_NAME)
        .map_err(|e| TransferError::Io(format!("replace resume record failed: {e}")))?;
    let dir_durability = sync_dir_handle(transfer_dir)?;
    Ok(combine_durability(
        combine_durability(payload_durability, proof_durability),
        combine_durability(record_durability, dir_durability),
    ))
}

/// Decode an untrusted on-disk record through the protocol's canonical bounded decoder.
pub fn load_single_file_resume_checkpoint(
    transfer_dir: &Dir,
    budgets: &ResourceBudgetManager,
) -> Result<SingleFileResumeCheckpoint, TransferError> {
    let _record_permit = budgets.try_acquire_open_file()?;
    let (file, evidence) = open_child_file_nofollow(transfer_dir, RESUME_RECORD_NAME, None, true)?;
    if evidence.size > MAX_RESUME_RECORD_BYTES as u64 {
        return Err(TransferError::Io("resume record exceeds byte bound".into()));
    }
    let mut bytes = Vec::with_capacity(evidence.size as usize);
    file.take(MAX_RESUME_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| TransferError::Io(format!("read resume record failed: {e}")))?;
    if bytes.len() > MAX_RESUME_RECORD_BYTES {
        return Err(TransferError::Io("resume record exceeds byte bound".into()));
    }
    let record: SingleFileResumeCheckpoint =
        decode_canonical_bounded(&bytes, MAX_RESUME_RECORD_BYTES)?;
    record.validate()?;
    Ok(record)
}

/// Rehash checkpointed payload using retained Bao parent hashes. Corrupt groups are
/// excluded, and no more than 31 verified islands are kept so the complement fits the
/// 32-range wire contract. This never treats a zero missing set as proof by itself.
pub fn verify_single_file_resume_checkpoint(
    transfer_dir: &Dir,
    record: &SingleFileResumeCheckpoint,
    budgets: &ResourceBudgetManager,
) -> Result<Vec<MissingFileRange>, TransferError> {
    record.validate()?;
    let total = record.commitment.total_bytes;
    let _payload_permit = budgets.try_acquire_open_file()?;
    let (payload, payload_evidence) =
        open_child_file_nofollow(transfer_dir, crate::STAGED_PAYLOAD_NAME, None, true)?;
    if payload_evidence.size < record.checkpointed_prefix || payload_evidence.size > total {
        return Err(TransferError::Io(
            "resume payload length contradicts record".into(),
        ));
    }
    let _proof_permit = budgets.try_acquire_open_file()?;
    let (proof, proof_evidence) =
        open_child_file_nofollow(transfer_dir, RESUME_PROOF_NAME, None, true)?;
    if proof_evidence.size != expected_outboard_bytes(total) {
        return Err(TransferError::Io(
            "resume proof length contradicts commitment".into(),
        ));
    }
    if total == 0 && record.commitment.bao_root != *blake3::hash(&[]).as_bytes() {
        return Err(TransferError::IntegrityMismatch(
            "empty resume Bao root mismatch".into(),
        ));
    }
    if record.checkpointed_prefix == 0 {
        return Ok(if total == 0 {
            Vec::new()
        } else {
            vec![MissingFileRange {
                start: 0,
                end: total,
            }]
        });
    }
    let tree = BaoTree::new(total, BAO_BLOCK_SIZE);
    let outboard = PreOrderOutboard {
        root: blake3::Hash::from(record.commitment.bao_root),
        tree,
        data: proof,
    };
    let requested =
        ChunkRanges::from(ChunkNum::full_chunks(0)..ChunkNum::chunks(record.checkpointed_prefix));
    let mut verified = Vec::<(u64, u64)>::new();
    for span in valid_ranges(outboard, payload, &requested) {
        let span = span.map_err(|e| TransferError::Io(format!("verify Bao proof failed: {e}")))?;
        let start = span.start.to_bytes();
        let end = span.end.to_bytes().min(record.checkpointed_prefix);
        if start >= end || !start.is_multiple_of(GROUP_BYTES) {
            continue;
        }
        if end != total && !end.is_multiple_of(GROUP_BYTES) {
            continue;
        }
        if let Some(last) = verified.last_mut()
            && last.1 == start
        {
            last.1 = end;
            continue;
        }
        if verified.len() == MAX_REUSABLE_ISLANDS {
            break;
        }
        verified.push((start, end));
    }
    let mut missing = Vec::new();
    let mut cursor = 0;
    for (start, end) in verified {
        if cursor < start {
            missing.push(MissingFileRange {
                start: cursor,
                end: start,
            });
        }
        cursor = end;
    }
    if cursor < total {
        missing.push(MissingFileRange {
            start: cursor,
            end: total,
        });
    }
    validate_file_resume_ranges(total, &missing)?;
    Ok(missing)
}
