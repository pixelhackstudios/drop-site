use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::confinement::{ConfinedReceiveRoot, sync_dir};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransferPhase {
    Receiving,
    Finalizing { target_name: String },
    Completed { final_name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DurableJournal {
    pub transfer_id: String,
    pub desired_name: String,
    pub total_bytes: u64,
    pub chunk_size: u64,
    pub expected_root_hash: [u8; 32],
    pub durable_chunks: Vec<bool>,
    pub phase: TransferPhase,
}

impl DurableJournal {
    pub fn new(
        transfer_id: &str,
        desired_name: &str,
        total_bytes: u64,
        chunk_size: u64,
        expected_root_hash: [u8; 32],
    ) -> Self {
        let num_chunks = total_bytes.div_ceil(chunk_size) as usize;
        Self {
            transfer_id: transfer_id.into(),
            desired_name: desired_name.into(),
            total_bytes,
            chunk_size,
            expected_root_hash,
            durable_chunks: vec![false; num_chunks],
            phase: TransferPhase::Receiving,
        }
    }

    /// Persist journal crash-consistently:
    /// 1. Write to `.journal.tmp`
    /// 2. `sync_all()` temp file
    /// 3. Atomic rename over `.journal`
    /// 4. `sync_dir()` containing directory metadata (INV-FS-03)
    pub fn persist_durable(&self, journal_dir: &Path) -> Result<()> {
        let tmp_path = journal_dir.join(format!("{}.journal.tmp", self.transfer_id));
        let final_path = journal_dir.join(format!("{}.journal", self.transfer_id));

        let mut encoded = Vec::new();
        ciborium::into_writer(self, &mut encoded).context("encode journal")?;
        {
            let mut f = std::fs::File::create(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp_path, &final_path)?;
        sync_dir(journal_dir)?;
        Ok(())
    }

    pub fn load(journal_dir: &Path, transfer_id: &str) -> Result<Self> {
        let path = journal_dir.join(format!("{transfer_id}.journal"));
        let bytes = std::fs::read(&path)?;
        Ok(ciborium::from_reader(bytes.as_slice())?)
    }
}

/// Write a batch of verified chunks into the staged payload file, sync payload data FIRST,
/// and only THEN durably commit the updated journal (INV-FS-03).
pub fn commit_verified_batch(
    staged_file: &mut std::fs::File,
    journal: &mut DurableJournal,
    journal_dir: &Path,
    chunks: &[(usize, &[u8], [u8; 32])],
) -> Result<()> {
    for &(idx, data, expected_chunk_hash) in chunks {
        if blake3::hash(data).as_bytes() != &expected_chunk_hash {
            bail!("refusing to write unverified chunk {idx}");
        }
        staged_file.seek(SeekFrom::Start(idx as u64 * journal.chunk_size))?;
        staged_file.write_all(data)?;
    }
    // Step 3: sync payload data BEFORE advancing journal!
    staged_file.sync_data()?;
    for &(idx, _, _) in chunks {
        journal.durable_chunks[idx] = true;
    }
    // Steps 4–6: write temp journal + sync + atomic replace + dir metadata sync.
    journal.persist_durable(journal_dir)?;
    Ok(())
}

/// Crash recovery revalidation: inspects on-disk staged file against expected chunk hashes
/// and returns indices of chunks that are missing, truncated, or corrupted.
pub fn recover_missing_chunks(
    staged_path: &Path,
    journal: &mut DurableJournal,
    expected_chunk_hashes: &[[u8; 32]],
) -> Result<Vec<usize>> {
    let mut f = std::fs::File::open(staged_path)?;
    let actual_len = f.metadata()?.len();
    let mut missing = Vec::new();
    let mut buf = vec![0u8; journal.chunk_size as usize];

    for (idx, expected) in expected_chunk_hashes.iter().enumerate() {
        let offset = idx as u64 * journal.chunk_size;
        let expected_len = (journal.total_bytes.saturating_sub(offset)).min(journal.chunk_size);
        let valid = if offset + expected_len <= actual_len {
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf[..expected_len as usize]).is_ok()
                && blake3::hash(&buf[..expected_len as usize]).as_bytes() == expected
        } else {
            false
        };
        journal.durable_chunks[idx] = valid;
        if !valid {
            missing.push(idx);
        }
    }
    Ok(missing)
}

/// Finalize transfer with post-finalization crash recovery support (INV-FS-04):
/// Records `Finalizing` durably before rename, performs atomic no-clobber rename,
/// and transitions to `Completed`. If a crash occurs after rename but before `Completed`
/// is written, `recover_post_finalization_crash` resolves cleanly without duplication.
pub fn finalize_with_crash_record(
    root: &ConfinedReceiveRoot,
    staged_rel: &str,
    journal: &mut DurableJournal,
    journal_dir: &Path,
    simulate_crash_after_rename: bool,
) -> Result<String> {
    journal.phase = TransferPhase::Finalizing {
        target_name: journal.desired_name.clone(),
    };
    journal.persist_durable(journal_dir)?;

    let final_name = root.finalize_no_clobber(staged_rel, &journal.desired_name)?;
    if simulate_crash_after_rename {
        // Simulate process crash AFTER atomic move succeeded, BEFORE Completed journal write!
        return Ok(final_name);
    }

    journal.phase = TransferPhase::Completed {
        final_name: final_name.clone(),
    };
    journal.persist_durable(journal_dir)?;
    Ok(final_name)
}

/// Recover a transfer interrupted in `TransferPhase::Finalizing` (INV-FS-04).
pub fn recover_post_finalization_crash(
    root: &ConfinedReceiveRoot,
    staged_abs: &Path,
    journal: &mut DurableJournal,
    journal_dir: &Path,
) -> Result<PathBuf> {
    let target_name = match &journal.phase {
        TransferPhase::Finalizing { target_name } => target_name.clone(),
        TransferPhase::Completed { final_name } => return Ok(root.root_path().join(final_name)),
        TransferPhase::Receiving => bail!("transfer not in finalizing state"),
    };

    if !staged_abs.exists() {
        // Staging file is gone -> check candidate final destination(s) by exact BLAKE3 root hash.
        let candidate = root.root_path().join(&target_name);
        if candidate.is_file() {
            let hash = blake3::hash(&std::fs::read(&candidate)?);
            if hash.as_bytes() == &journal.expected_root_hash {
                journal.phase = TransferPhase::Completed {
                    final_name: target_name,
                };
                journal.persist_durable(journal_dir)?;
                return Ok(candidate);
            }
        }
        bail!("staged file missing and finalized target could not be verified");
    }
    bail!("staged file still exists; safe to retry finalize_no_clobber")
}
