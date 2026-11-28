use dropsite_protocol::{
    MAX_MANIFEST_CHUNK_BYTES, MAX_MANIFEST_RECORD_BYTES, ManifestDirRecord, ManifestFileRecord,
    ManifestHeader, PROTOCOL_VERSION_V2, encode_cde_bounded,
};

use crate::folder_manifest::ManifestFileEntry;
use crate::{
    ManifestMemoryPermit, ResourceBudgetManager, TransferBudgetConfig, TransferError,
    ValidatedFileName, ValidatedRelPath,
};

/// Compute exact `(manifest_bytes, manifest_hash)` in O(1) RAM using a single reusable record
/// buffer, without materializing the full canonical manifest in memory (`P1-04`).
pub fn compute_manifest_digest(
    root_name: &ValidatedFileName,
    dirs: &[ValidatedRelPath],
    files: &[ManifestFileEntry],
    cfg: &TransferBudgetConfig,
) -> Result<(u64, [u8; 32]), TransferError> {
    let total_bytes = validate_manifest_inputs(dirs, files, cfg)?;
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
        let rec = ManifestDirRecord {
            path: d.as_str().to_owned(),
        };
        feed_record(&encode_cde_bounded(&rec, MAX_MANIFEST_RECORD_BYTES)?)?;
    }
    for f in files {
        let rec = ManifestFileRecord {
            path: f.path.as_str().to_owned(),
            size: f.size,
        };
        feed_record(&encode_cde_bounded(&rec, MAX_MANIFEST_RECORD_BYTES)?)?;
    }
    Ok((total_manifest_bytes, *hasher.finalize().as_bytes()))
}

enum EncodePhase {
    Header,
    Dirs(usize),
    Files(usize),
    Done,
}

/// Incremental, O(1)-RAM canonical manifest chunk encoder (`P1-04`).
/// Emits sequential `(seq, chunk_bytes, is_last)` chunks of `1..=max_chunk_bytes` without ever
/// materializing the complete raw manifest buffer in memory.
pub struct CanonicalManifestEncoder<'a> {
    root_name: &'a ValidatedFileName,
    dirs: &'a [ValidatedRelPath],
    files: &'a [ManifestFileEntry],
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
        cfg: &TransferBudgetConfig,
        max_chunk_bytes: usize,
    ) -> Result<Self, TransferError> {
        if max_chunk_bytes == 0 || max_chunk_bytes > MAX_MANIFEST_CHUNK_BYTES {
            return Err(TransferError::InvalidFileName(format!(
                "manifest chunk size {max_chunk_bytes} out of bounds (1..={MAX_MANIFEST_CHUNK_BYTES})"
            )));
        }
        let total_bytes = validate_manifest_inputs(dirs, files, cfg)?;
        Ok(Self {
            root_name,
            dirs,
            files,
            total_bytes,
            max_manifest_bytes: cfg.max_manifest_bytes,
            max_chunk_bytes,
            phase: EncodePhase::Header,
            pending: Vec::with_capacity(MAX_MANIFEST_RECORD_BYTES + 4),
            pending_off: 0,
            emitted_bytes: 0,
            seq: 0,
            hasher: blake3::Hasher::new_derive_key("dropsite-v1-folder-manifest"),
        })
    }

    /// Emit the next sequential `(seq, chunk_bytes, is_last)` chunk, or `Ok(None)` once complete.
    pub fn next_chunk(&mut self) -> Result<Option<(u64, Vec<u8>, bool)>, TransferError> {
        if self.pending_off >= self.pending.len() && matches!(self.phase, EncodePhase::Done) {
            return Ok(None);
        }
        let mut chunk = Vec::with_capacity(self.max_chunk_bytes.min(4096));
        while chunk.len() < self.max_chunk_bytes {
            if self.pending_off >= self.pending.len() && !self.encode_next_record()? {
                break;
            }
            let avail = self.pending.len() - self.pending_off;
            let take = avail.min(self.max_chunk_bytes - chunk.len());
            chunk.extend_from_slice(&self.pending[self.pending_off..self.pending_off + take]);
            self.pending_off += take;
        }
        if chunk.is_empty() {
            return Ok(None);
        }
        // Peek whether any record remains so `is_last` is exact even on chunk-size boundaries.
        if self.pending_off >= self.pending.len() && !matches!(self.phase, EncodePhase::Done) {
            let _ = self.encode_next_record()?;
        }
        let is_last =
            self.pending_off >= self.pending.len() && matches!(self.phase, EncodePhase::Done);
        self.hasher.update(&chunk);
        let seq = self.seq;
        self.seq += 1;
        Ok(Some((seq, chunk, is_last)))
    }

    pub fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }

    pub fn finalize_hash(&self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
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

/// Budget-accounted contiguous manifest encoder (reserves `ManifestMemoryPermit` BEFORE allocating
/// the output buffer). Production senders stream via `CanonicalManifestEncoder` directly (`P1-04`).
pub fn encode_canonical_manifest_budgeted(
    root_name: &ValidatedFileName,
    dirs: &[ValidatedRelPath],
    files: &[ManifestFileEntry],
    budgets: &ResourceBudgetManager,
) -> Result<(Vec<u8>, [u8; 32], ManifestMemoryPermit), TransferError> {
    let cfg = budgets.config();
    let (byte_len, digest) = compute_manifest_digest(root_name, dirs, files, cfg)?;
    let byte_len_usize = usize::try_from(byte_len)
        .map_err(|_| TransferError::BudgetExceeded("manifest length exceeds usize".into()))?;
    let permit = budgets.try_reserve_manifest_memory(byte_len_usize)?;
    let mut out = Vec::with_capacity(byte_len_usize);
    let mut enc =
        CanonicalManifestEncoder::new(root_name, dirs, files, cfg, MAX_MANIFEST_CHUNK_BYTES)?;
    while let Some((_seq, chunk, _is_last)) = enc.next_chunk()? {
        out.extend_from_slice(&chunk);
    }
    debug_assert_eq!(out.len(), byte_len_usize);
    debug_assert_eq!(enc.finalize_hash(), digest);
    Ok((out, digest, permit))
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
