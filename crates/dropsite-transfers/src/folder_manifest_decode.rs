use std::collections::HashSet;
use std::mem::size_of;

use dropsite_protocol::{
    MAX_MANIFEST_RECORD_BYTES, ManifestDirRecord, ManifestFileRecord, ManifestHeader,
    PROTOCOL_VERSION_V2, decode_canonical_bounded,
};

use crate::folder_manifest::{
    CanonicalFolderManifest, ManifestFileEntry, ValidatedFolderOffer, normalized_collision_path,
};
use crate::{ManifestMemoryPermit, ResourceBudgetManager, TransferError, ValidatedRelPath};

const MANIFEST_PERMIT_TRANCHE_BYTES: usize = 64 * 1024;
const HASHSET_ENTRY_OVERHEAD_BYTES: usize = 48;

/// Incremental, memory-accounted canonical manifest decoder & whole-tree `INV-FS-01` validator.
/// Decodes length-prefixed records as chunks arrive (zero duplicate full raw wire buffer) and
/// releases transient collision-index scratch permits immediately on `finish()`.
pub struct StreamingManifestDecoder {
    offer: ValidatedFolderOffer,
    budgets: ResourceBudgetManager,
    max_depth: usize,
    hasher: blake3::Hasher,
    received_bytes: u64,
    scratch: Vec<u8>,
    header_seen: bool,
    dirs: Vec<ValidatedRelPath>,
    files: Vec<ManifestFileEntry>,
    dir_exact_set: HashSet<String>,
    collision_set: HashSet<String>,
    accumulated_bytes: u64,
    retained_tracked: usize,
    retained_reserved: usize,
    retained_permits: Vec<ManifestMemoryPermit>,
    scratch_tracked: usize,
    scratch_reserved: usize,
    scratch_permits: Vec<ManifestMemoryPermit>,
}

impl StreamingManifestDecoder {
    pub fn new(
        offer: ValidatedFolderOffer,
        budgets: ResourceBudgetManager,
    ) -> Result<Self, TransferError> {
        let max_depth = budgets.config().max_folder_depth;
        let init_scratch = MAX_MANIFEST_RECORD_BYTES + 4;
        let scratch_permit = budgets.try_reserve_manifest_memory(init_scratch)?;
        Ok(Self {
            offer,
            budgets,
            max_depth,
            hasher: blake3::Hasher::new_derive_key("dropsite-v1-folder-manifest"),
            received_bytes: 0,
            scratch: Vec::with_capacity(init_scratch.min(8192)),
            header_seen: false,
            dirs: Vec::new(),
            files: Vec::new(),
            dir_exact_set: HashSet::new(),
            collision_set: HashSet::new(),
            accumulated_bytes: 0,
            retained_tracked: 0,
            retained_reserved: 0,
            retained_permits: Vec::new(),
            scratch_tracked: init_scratch,
            scratch_reserved: init_scratch,
            scratch_permits: vec![scratch_permit],
        })
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), TransferError> {
        if chunk.is_empty() {
            return Err(TransferError::InvalidFileName("empty manifest chunk".into()));
        }
        let next = self
            .received_bytes
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| TransferError::BudgetExceeded("manifest byte counter overflow".into()))?;
        if next > self.offer.manifest_bytes {
            return Err(TransferError::IntegrityMismatch(
                "manifest stream exceeded declared manifest_bytes".into(),
            ));
        }
        self.received_bytes = next;
        self.hasher.update(chunk);
        self.scratch.extend_from_slice(chunk);
        self.drain_records()
    }

    pub fn finish(
        self,
    ) -> Result<(CanonicalFolderManifest, Vec<ManifestMemoryPermit>), TransferError> {
        if self.received_bytes != self.offer.manifest_bytes || !self.scratch.is_empty() {
            return Err(TransferError::IntegrityMismatch(
                "manifest stream truncated or has trailing record bytes".into(),
            ));
        }
        if !self.header_seen
            || self.dirs.len() as u64 != self.offer.dir_count
            || self.files.len() as u64 != self.offer.file_count
            || self.accumulated_bytes != self.offer.total_bytes
        {
            return Err(TransferError::IntegrityMismatch(
                "decoded manifest counts or total_bytes do not match FolderOffer".into(),
            ));
        }
        let actual_hash = self.hasher.finalize();
        if actual_hash != blake3::Hash::from(self.offer.manifest_hash) {
            return Err(TransferError::IntegrityMismatch(
                "canonical manifest hash does not match FolderOffer.manifest_hash".into(),
            ));
        }
        // Explicitly release transient collision-index & exact-dir scratch memory permits.
        drop(self.dir_exact_set);
        drop(self.collision_set);
        drop(self.scratch);
        drop(self.scratch_permits);
        Ok((
            CanonicalFolderManifest {
                root_name: self.offer.root_name,
                dirs: self.dirs,
                files: self.files,
                total_bytes: self.accumulated_bytes,
                manifest_bytes: self.received_bytes,
                manifest_hash: *actual_hash.as_bytes(),
            },
            self.retained_permits,
        ))
    }

    fn drain_records(&mut self) -> Result<(), TransferError> {
        let mut offset = 0usize;
        while self.scratch.len().saturating_sub(offset) >= 4 {
            let rec_len = u32::from_be_bytes([
                self.scratch[offset],
                self.scratch[offset + 1],
                self.scratch[offset + 2],
                self.scratch[offset + 3],
            ]) as usize;
            if rec_len == 0 || rec_len > MAX_MANIFEST_RECORD_BYTES {
                return Err(TransferError::InvalidFileName(format!(
                    "manifest record length {rec_len} out of bounds"
                )));
            }
            if self.scratch.len().saturating_sub(offset + 4) < rec_len {
                break;
            }
            let body = self.scratch[offset + 4..offset + 4 + rec_len].to_vec();
            self.process_record(&body)?;
            offset += 4 + rec_len;
        }
        if offset > 0 {
            self.scratch.drain(..offset);
        }
        Ok(())
    }

    fn process_record(&mut self, body: &[u8]) -> Result<(), TransferError> {
        if !self.header_seen {
            let hdr: ManifestHeader = decode_canonical_bounded(body, MAX_MANIFEST_RECORD_BYTES)?;
            if hdr.version != PROTOCOL_VERSION_V2
                || hdr.root_name != self.offer.root_name.as_str()
                || hdr.dir_count != self.offer.dir_count
                || hdr.file_count != self.offer.file_count
                || hdr.total_bytes != self.offer.total_bytes
            {
                return Err(TransferError::IntegrityMismatch(
                    "ManifestHeader does not match accepted FolderOffer".into(),
                ));
            }
            self.header_seen = true;
            return Ok(());
        }
        if (self.dirs.len() as u64) < self.offer.dir_count {
            return self.process_dir_record(body);
        }
        if (self.files.len() as u64) < self.offer.file_count {
            return self.process_file_record(body);
        }
        Err(TransferError::IntegrityMismatch(
            "unexpected extra manifest record beyond declared counts".into(),
        ))
    }

    fn process_dir_record(&mut self, body: &[u8]) -> Result<(), TransferError> {
        let rec: ManifestDirRecord = decode_canonical_bounded(body, MAX_MANIFEST_RECORD_BYTES)?;
        let rel = ValidatedRelPath::parse(&rec.path, self.max_depth)?;
        if let Some(prev) = self.dirs.last()
            && prev.as_str() >= rel.as_str()
        {
            return Err(TransferError::InvalidFileName(
                "manifest directories not in strictly ascending UTF-8 order".into(),
            ));
        }
        if let Some(parent) = rel.parent()
            && !self.dir_exact_set.contains(parent)
        {
            return Err(TransferError::InvalidFileName(
                "manifest directory missing declared parent directory".into(),
            ));
        }
        let ckey = normalized_collision_path(&rel);
        self.account_scratch(rel.as_str().len() + ckey.len() + HASHSET_ENTRY_OVERHEAD_BYTES * 2)?;
        if !self.collision_set.insert(ckey) {
            return Err(TransferError::InvalidFileName(
                "case or Unicode D145 directory collision in manifest".into(),
            ));
        }
        self.dir_exact_set.insert(rel.as_str().to_owned());
        self.account_retained(rel.as_str().len() + size_of::<ValidatedRelPath>())?;
        self.dirs.push(rel);
        Ok(())
    }

    fn process_file_record(&mut self, body: &[u8]) -> Result<(), TransferError> {
        let rec: ManifestFileRecord = decode_canonical_bounded(body, MAX_MANIFEST_RECORD_BYTES)?;
        let rel = ValidatedRelPath::parse(&rec.path, self.max_depth)?;
        if let Some(prev) = self.files.last()
            && prev.path.as_str() >= rel.as_str()
        {
            return Err(TransferError::InvalidFileName(
                "manifest files not in strictly ascending UTF-8 order".into(),
            ));
        }
        if let Some(parent) = rel.parent()
            && !self.dir_exact_set.contains(parent)
        {
            return Err(TransferError::InvalidFileName(
                "manifest file missing declared parent directory".into(),
            ));
        }
        let ckey = normalized_collision_path(&rel);
        self.account_scratch(ckey.len() + HASHSET_ENTRY_OVERHEAD_BYTES)?;
        if !self.collision_set.insert(ckey) {
            return Err(TransferError::InvalidFileName(
                "case, Unicode D145, or file/dir prefix collision in manifest".into(),
            ));
        }
        self.accumulated_bytes = self
            .accumulated_bytes
            .checked_add(rec.size)
            .ok_or_else(|| TransferError::InvalidFileName("manifest total_bytes overflow".into()))?;
        if self.accumulated_bytes > self.offer.total_bytes {
            return Err(TransferError::IntegrityMismatch(
                "manifest file sizes exceed FolderOffer.total_bytes".into(),
            ));
        }
        // Account for retained ManifestFileEntry + per-file 32-byte bao_root reserved for streaming.
        self.account_retained(rel.as_str().len() + size_of::<ManifestFileEntry>() + 32)?;
        self.files.push(ManifestFileEntry { path: rel, size: rec.size });
        Ok(())
    }

    fn account_retained(&mut self, bytes: usize) -> Result<(), TransferError> {
        self.retained_tracked = self.retained_tracked.saturating_add(bytes);
        while self.retained_tracked > self.retained_reserved {
            let need = (self.retained_tracked - self.retained_reserved)
                .max(MANIFEST_PERMIT_TRANCHE_BYTES);
            let permit = self.budgets.try_reserve_manifest_memory(need)?;
            self.retained_reserved += need;
            self.retained_permits.push(permit);
        }
        Ok(())
    }

    fn account_scratch(&mut self, bytes: usize) -> Result<(), TransferError> {
        self.scratch_tracked = self.scratch_tracked.saturating_add(bytes);
        while self.scratch_tracked > self.scratch_reserved {
            let need =
                (self.scratch_tracked - self.scratch_reserved).max(MANIFEST_PERMIT_TRANCHE_BYTES);
            let permit = self.budgets.try_reserve_manifest_memory(need)?;
            self.scratch_reserved += need;
            self.scratch_permits.push(permit);
        }
        Ok(())
    }
}
