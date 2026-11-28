use dropsite_protocol::{
    MAX_MANIFEST_CHUNK_BYTES, MAX_MANIFEST_RECORD_BYTES, ManifestDirRecord, ManifestFileRecord,
    ManifestHeader, PROTOCOL_VERSION_V2, encode_cde_bounded,
};

use crate::folder_manifest::ManifestFileEntry;
use crate::{
    ManifestMemoryPermit, ResourceBudgetManager, TransferBudgetConfig, TransferError,
    ValidatedFileName, ValidatedRelPath,
};

/// Budgeted scratch reservation for `CanonicalManifestEncoder` and `compute_manifest_digest`:
/// covers `pending` record buffer (`4,612` B) plus per-record CBOR `Value` and serialization
/// scratch (`8x MAX_MANIFEST_RECORD_BYTES`). Verified via `#[global_allocator]` instrumentation.
pub const ENCODER_SCRATCH_BYTES: usize =
    (MAX_MANIFEST_RECORD_BYTES + 4) + (MAX_MANIFEST_RECORD_BYTES * 8);

/// Ownership-safe outgoing manifest chunk pairing encoded wire bytes with the `ManifestMemoryPermit`
/// accounting for its heap allocation until the transport finishes writing and drops it (`P1-04`).
#[derive(Debug)]
pub struct BudgetedManifestChunk {
    seq: u64,
    data: Vec<u8>,
    is_last: bool,
    _permit: ManifestMemoryPermit,
}

impl BudgetedManifestChunk {
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn is_last(&self) -> bool {
        self.is_last
    }
    pub fn accounted_bytes(&self) -> usize {
        self._permit.bytes()
    }

    /// Move the already-budgeted chunk buffer alongside its owning `ManifestMemoryPermit`
    /// without duplicating `Vec<u8>` (`P1-01`).
    pub fn into_parts(self) -> (u64, Vec<u8>, bool, ManifestMemoryPermit) {
        (self.seq, self.data, self.is_last, self._permit)
    }
}

/// Compute exact `(manifest_bytes, manifest_hash)` in O(1) RAM under the global manifest memory
/// budget, without materializing the full canonical manifest in memory (`P1-04`).
pub fn compute_manifest_digest(
    root_name: &ValidatedFileName,
    dirs: &[ValidatedRelPath],
    files: &[ManifestFileEntry],
    budgets: &ResourceBudgetManager,
) -> Result<(u64, [u8; 32]), TransferError> {
    let cfg = budgets.config();
    let total_bytes = validate_manifest_inputs(dirs, files, cfg)?;
    let _scratch_permit = budgets.try_reserve_manifest_memory(ENCODER_SCRATCH_BYTES)?;
    let mut hasher = blake3::Hasher::new_derive_key("dropsite-v1-folder-manifest");
    let mut total_manifest_bytes = 0u64;

    let mut feed_record = |rec_bytes: &[u8]| -> Result<(), TransferError> {
        let len_prefix = (rec_bytes.len() as u32).to_be_bytes();
        let next = total_manifest_bytes
            .checked_add(4)
            .and_then(|v| v.checked_add(rec_bytes.len() as u64))
            .ok_or_else(|| TransferError::BudgetExceeded("manifest byte length overflow".into()))?;
        if next > cfg.max_manifest_bytes as u64 {
            return Err(TransferError::BudgetExceeded(format!(
                "encoded manifest exceeds max_manifest_bytes ({})",
                cfg.max_manifest_bytes
            )));
        }
        hasher.update(&len_prefix);
        hasher.update(rec_bytes);
        total_manifest_bytes = next;
        Ok(())
    };

    let header = ManifestHeader {
        version: PROTOCOL_VERSION_V2,
        root_name: root_name.as_str().to_owned(),
        dir_count: dirs.len() as u64,
        file_count: files.len() as u64,
        total_bytes,
    };
    feed_record(&encode_cde_bounded(&header, MAX_MANIFEST_RECORD_BYTES)?)?;
    for d in dirs {
        feed_record(&encode_cde_bounded(
            &ManifestDirRecord {
                path: d.as_str().to_owned(),
            },
            MAX_MANIFEST_RECORD_BYTES,
        )?)?;
    }
    for f in files {
        feed_record(&encode_cde_bounded(
            &ManifestFileRecord {
                path: f.path.as_str().to_owned(),
                size: f.size,
            },
            MAX_MANIFEST_RECORD_BYTES,
        )?)?;
    }
    Ok((total_manifest_bytes, *hasher.finalize().as_bytes()))
}

enum EncodePhase {
    Header,
    Dirs(usize),
    Files(usize),
    Done,
}

/// Incremental, budget-owned canonical manifest chunk encoder (`P1-04`).
///
/// Holds an owned `ManifestMemoryPermit` for its pending record buffer and per-record CBOR scratch,
/// and issues ownership-safe `BudgetedManifestChunk` values whose permits remain held until the
/// transport consumes and drops each chunk.
pub struct CanonicalManifestEncoder<'a> {
    root_name: &'a ValidatedFileName,
    dirs: &'a [ValidatedRelPath],
    files: &'a [ManifestFileEntry],
    budgets: ResourceBudgetManager,
    _scratch_permit: ManifestMemoryPermit,
    total_bytes: u64,
    max_manifest_bytes: usize,
    max_chunk_bytes: usize,
    phase: EncodePhase,
    pending: Vec<u8>,
    pending_off: usize,
    emitted_bytes: u64,
    seq: u64,
    hasher: blake3::Hasher,
}

impl<'a> CanonicalManifestEncoder<'a> {
    pub fn new(
        root_name: &'a ValidatedFileName,
        dirs: &'a [ValidatedRelPath],
        files: &'a [ManifestFileEntry],
        budgets: ResourceBudgetManager,
        max_chunk_bytes: usize,
    ) -> Result<Self, TransferError> {
        if max_chunk_bytes == 0 || max_chunk_bytes > MAX_MANIFEST_CHUNK_BYTES {
            return Err(TransferError::InvalidFileName(format!(
                "manifest chunk size {max_chunk_bytes} out of bounds (1..={MAX_MANIFEST_CHUNK_BYTES})"
            )));
        }
        let cfg = budgets.config();
        let total_bytes = validate_manifest_inputs(dirs, files, cfg)?;
        let max_manifest_bytes = cfg.max_manifest_bytes;
        let scratch_permit = budgets.try_reserve_manifest_memory(ENCODER_SCRATCH_BYTES)?;
        Ok(Self {
            root_name,
            dirs,
            files,
            budgets,
            _scratch_permit: scratch_permit,
            total_bytes,
            max_manifest_bytes,
            max_chunk_bytes,
            phase: EncodePhase::Header,
            pending: Vec::with_capacity(MAX_MANIFEST_RECORD_BYTES + 4),
            pending_off: 0,
            emitted_bytes: 0,
            seq: 0,
            hasher: blake3::Hasher::new_derive_key("dropsite-v1-folder-manifest"),
        })
    }

    pub fn scratch_accounted_bytes(&self) -> usize {
        self._scratch_permit.bytes()
    }
    pub fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }
    pub fn finalize_hash(&self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }

    /// Emit the next sequential `BudgetedManifestChunk`, or `Ok(None)` once complete.
    pub fn next_chunk(&mut self) -> Result<Option<BudgetedManifestChunk>, TransferError> {
        if self.pending_off >= self.pending.len() && matches!(self.phase, EncodePhase::Done) {
            return Ok(None);
        }
        let chunk_permit = self
            .budgets
            .try_reserve_manifest_memory(self.max_chunk_bytes)?;
        let mut chunk = Vec::with_capacity(self.max_chunk_bytes);
        while chunk.len() < self.max_chunk_bytes {
            if self.pending_off >= self.pending.len() && !self.encode_next_record()? {
                break;
            }
            let take =
                (self.pending.len() - self.pending_off).min(self.max_chunk_bytes - chunk.len());
            chunk.extend_from_slice(&self.pending[self.pending_off..self.pending_off + take]);
            self.pending_off += take;
        }
        if chunk.is_empty() {
            return Ok(None);
        }
        if self.pending_off >= self.pending.len() && !matches!(self.phase, EncodePhase::Done) {
            let _ = self.encode_next_record()?;
        }
        let is_last =
            self.pending_off >= self.pending.len() && matches!(self.phase, EncodePhase::Done);
        self.hasher.update(&chunk);
        let seq = self.seq;
        self.seq += 1;
        Ok(Some(BudgetedManifestChunk {
            seq,
            data: chunk,
            is_last,
            _permit: chunk_permit,
        }))
    }

    fn encode_next_record(&mut self) -> Result<bool, TransferError> {
        self.pending.clear();
        self.pending_off = 0;
        let enc = match self.phase {
            EncodePhase::Header => {
                self.phase = if !self.dirs.is_empty() {
                    EncodePhase::Dirs(0)
                } else if !self.files.is_empty() {
                    EncodePhase::Files(0)
                } else {
                    EncodePhase::Done
                };
                encode_cde_bounded(
                    &ManifestHeader {
                        version: PROTOCOL_VERSION_V2,
                        root_name: self.root_name.as_str().to_owned(),
                        dir_count: self.dirs.len() as u64,
                        file_count: self.files.len() as u64,
                        total_bytes: self.total_bytes,
                    },
                    MAX_MANIFEST_RECORD_BYTES,
                )?
            }
            EncodePhase::Dirs(idx) => {
                let d = &self.dirs[idx];
                self.phase = if idx + 1 < self.dirs.len() {
                    EncodePhase::Dirs(idx + 1)
                } else if !self.files.is_empty() {
                    EncodePhase::Files(0)
                } else {
                    EncodePhase::Done
                };
                encode_cde_bounded(
                    &ManifestDirRecord {
                        path: d.as_str().to_owned(),
                    },
                    MAX_MANIFEST_RECORD_BYTES,
                )?
            }
            EncodePhase::Files(idx) => {
                let f = &self.files[idx];
                self.phase = if idx + 1 < self.files.len() {
                    EncodePhase::Files(idx + 1)
                } else {
                    EncodePhase::Done
                };
                encode_cde_bounded(
                    &ManifestFileRecord {
                        path: f.path.as_str().to_owned(),
                        size: f.size,
                    },
                    MAX_MANIFEST_RECORD_BYTES,
                )?
            }
            EncodePhase::Done => return Ok(false),
        };
        let next = self
            .emitted_bytes
            .checked_add(4)
            .and_then(|v| v.checked_add(enc.len() as u64))
            .ok_or_else(|| TransferError::BudgetExceeded("manifest byte length overflow".into()))?;
        if next > self.max_manifest_bytes as u64 {
            return Err(TransferError::BudgetExceeded(format!(
                "encoded manifest exceeds max_manifest_bytes ({})",
                self.max_manifest_bytes
            )));
        }
        self.emitted_bytes = next;
        self.pending
            .extend_from_slice(&(enc.len() as u32).to_be_bytes());
        self.pending.extend_from_slice(&enc);
        Ok(true)
    }
}

fn validate_manifest_inputs(
    dirs: &[ValidatedRelPath],
    files: &[ManifestFileEntry],
    cfg: &TransferBudgetConfig,
) -> Result<u64, TransferError> {
    let total_entries = (dirs.len() as u64)
        .checked_add(files.len() as u64)
        .ok_or_else(|| TransferError::BudgetExceeded("folder entry count overflow".into()))?;
    if total_entries > cfg.max_folder_entries {
        return Err(TransferError::BudgetExceeded(format!(
            "folder entry count {total_entries} exceeds max_folder_entries ({})",
            cfg.max_folder_entries
        )));
    }
    let mut total_bytes = 0u64;
    for f in files {
        total_bytes = total_bytes
            .checked_add(f.size)
            .ok_or_else(|| TransferError::InvalidFileName("folder total_bytes overflow".into()))?;
    }
    Ok(total_bytes)
}
