use std::collections::HashSet;
use std::mem::size_of;

use dropsite_protocol::{
    MAX_MANIFEST_CHUNK_BYTES, MAX_MANIFEST_RECORD_BYTES, ManifestDirRecord, ManifestFileRecord,
    ManifestHeader, PROTOCOL_VERSION_V2, decode_canonical_bounded_with_limits,
};

const MANIFEST_RECORD_MAX_CBOR_DEPTH: usize = 2;
const MANIFEST_RECORD_MAX_CBOR_ITEMS: usize = 16;

fn decode_manifest_rec<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(
    body: &[u8],
) -> Result<T, TransferError> {
    Ok(decode_canonical_bounded_with_limits(
        body,
        MAX_MANIFEST_RECORD_BYTES,
        MANIFEST_RECORD_MAX_CBOR_DEPTH,
        MANIFEST_RECORD_MAX_CBOR_ITEMS,
    )?)
}

use crate::folder_manifest::{
    BudgetedFolderManifest, CanonicalFolderManifest, ManifestFileEntry, ValidatedFolderOffer,
    normalized_collision_path,
};
use crate::folder_manifest_accounting::{
    FIXED_DECODE_SCRATCH_BYTES, check_order_and_parent, grow_permit_to, hashset_insert_budget,
    plan_vec_growth, validate_rec_len, vec_realloc_overlap_bytes,
};
use crate::{ManifestMemoryPermit, ResourceBudgetManager, TransferError, ValidatedRelPath};

/// Incremental, pre-allocation memory-accounted canonical manifest decoder & `INV-FS-01` validator.
///
/// Decodes records directly from borrowed chunk slices (using only a fixed 4,608-byte partial-record
/// buffer across chunk boundaries), reserves `Vec`/`HashSet` permanent growth AND transient
/// old+new reallocation overlap BEFORE allocating (`P1-01`), releases transient scratch permits on
/// `finish()`, and returns an ownership-safe `BudgetedFolderManifest` (`P1-02`).
pub struct StreamingManifestDecoder {
    offer: ValidatedFolderOffer,
    budgets: ResourceBudgetManager,
    max_depth: usize,
    hasher: blake3::Hasher,
    received_bytes: u64,
    len_buf: [u8; 4],
    len_filled: usize,
    partial_target: usize,
    partial_rec: Vec<u8>,
    header_seen: bool,
    dirs: Vec<ValidatedRelPath>,
    files: Vec<ManifestFileEntry>,
    dir_exact_set: HashSet<String>,
    collision_set: HashSet<String>,
    accumulated_bytes: u64,
    retained_tracked: usize,
    retained_permit: ManifestMemoryPermit,
    scratch_tracked: usize,
    scratch_permit: ManifestMemoryPermit,
}

impl StreamingManifestDecoder {
    pub fn new(
        offer: ValidatedFolderOffer,
        budgets: ResourceBudgetManager,
    ) -> Result<Self, TransferError> {
        let max_depth = budgets.config().max_folder_depth;
        let root_bytes = offer.root_name.capacity_bytes();
        let retained_permit = budgets.try_reserve_manifest_memory(root_bytes)?;
        let scratch_permit = budgets.try_reserve_manifest_memory(FIXED_DECODE_SCRATCH_BYTES)?;
        Ok(Self {
            offer,
            budgets,
            max_depth,
            hasher: blake3::Hasher::new_derive_key("dropsite-v1-folder-manifest"),
            received_bytes: 0,
            len_buf: [0; 4],
            len_filled: 0,
            partial_target: 0,
            partial_rec: Vec::with_capacity(MAX_MANIFEST_RECORD_BYTES),
            header_seen: false,
            dirs: Vec::new(),
            files: Vec::new(),
            dir_exact_set: HashSet::new(),
            collision_set: HashSet::new(),
            accumulated_bytes: 0,
            retained_tracked: root_bytes,
            retained_permit,
            scratch_tracked: FIXED_DECODE_SCRATCH_BYTES,
            scratch_permit,
        })
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), TransferError> {
        if chunk.is_empty() || chunk.len() > MAX_MANIFEST_CHUNK_BYTES {
            return Err(TransferError::InvalidFileName(format!(
                "manifest chunk length {} out of bounds (1..={MAX_MANIFEST_CHUNK_BYTES})",
                chunk.len()
            )));
        }
        let next = self
            .received_bytes
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| {
                TransferError::BudgetExceeded("manifest byte counter overflow".into())
            })?;
        if next > self.offer.manifest_bytes {
            return Err(TransferError::IntegrityMismatch(
                "manifest exceeded declared bytes".into(),
            ));
        }
        self.received_bytes = next;
        self.hasher.update(chunk);
        self.process_chunk_bytes(chunk)
    }

    pub fn finish(self) -> Result<BudgetedFolderManifest, TransferError> {
        if self.received_bytes != self.offer.manifest_bytes
            || self.len_filled != 0
            || self.partial_target != 0
            || !self.partial_rec.is_empty()
        {
            return Err(TransferError::IntegrityMismatch(
                "manifest truncated or trailing bytes".into(),
            ));
        }
        if !self.header_seen
            || self.dirs.len() as u64 != self.offer.dir_count
            || self.files.len() as u64 != self.offer.file_count
            || self.accumulated_bytes != self.offer.total_bytes
        {
            return Err(TransferError::IntegrityMismatch(
                "manifest counts mismatch FolderOffer".into(),
            ));
        }
        let actual_hash = self.hasher.finalize();
        if actual_hash != blake3::Hash::from(self.offer.manifest_hash) {
            return Err(TransferError::IntegrityMismatch(
                "manifest hash mismatch".into(),
            ));
        }
        drop(self.dir_exact_set);
        drop(self.collision_set);
        drop(self.partial_rec);
        drop(self.scratch_permit);
        let manifest = CanonicalFolderManifest {
            root_name: self.offer.root_name,
            dirs: self.dirs,
            files: self.files,
            total_bytes: self.accumulated_bytes,
            manifest_bytes: self.received_bytes,
            manifest_hash: *actual_hash.as_bytes(),
        };
        Ok(BudgetedFolderManifest::new(manifest, self.retained_permit))
    }

    fn process_chunk_bytes(&mut self, chunk: &[u8]) -> Result<(), TransferError> {
        let mut pos = 0usize;
        while pos < chunk.len() {
            if self.partial_target == 0 && self.len_filled == 0 && chunk.len() - pos >= 4 {
                let rec_len = u32::from_be_bytes(chunk[pos..pos + 4].try_into().unwrap()) as usize;
                validate_rec_len(rec_len)?;
                pos += 4;
                if chunk.len() - pos >= rec_len {
                    self.process_record(&chunk[pos..pos + rec_len])?;
                    pos += rec_len;
                    continue;
                }
                self.partial_rec.clear();
                self.partial_rec.extend_from_slice(&chunk[pos..]);
                self.partial_target = rec_len;
                break;
            }
            if self.partial_target == 0 {
                let take = (4 - self.len_filled).min(chunk.len() - pos);
                self.len_buf[self.len_filled..self.len_filled + take]
                    .copy_from_slice(&chunk[pos..pos + take]);
                self.len_filled += take;
                pos += take;
                if self.len_filled == 4 {
                    let rec_len = u32::from_be_bytes(self.len_buf) as usize;
                    validate_rec_len(rec_len)?;
                    self.len_filled = 0;
                    self.partial_rec.clear();
                    self.partial_target = rec_len;
                }
                continue;
            }
            let take = (self.partial_target - self.partial_rec.len()).min(chunk.len() - pos);
            self.partial_rec.extend_from_slice(&chunk[pos..pos + take]);
            pos += take;
            if self.partial_rec.len() == self.partial_target {
                let mut buf = std::mem::take(&mut self.partial_rec);
                let res = self.process_record(&buf);
                buf.clear();
                self.partial_rec = buf;
                self.partial_target = 0;
                res?;
            }
        }
        Ok(())
    }

    fn process_record(&mut self, body: &[u8]) -> Result<(), TransferError> {
        if !self.header_seen {
            let hdr: ManifestHeader = decode_manifest_rec(body)?;
            if hdr.version != PROTOCOL_VERSION_V2
                || hdr.root_name != self.offer.root_name.as_str()
                || hdr.dir_count != self.offer.dir_count
                || hdr.file_count != self.offer.file_count
                || hdr.total_bytes != self.offer.total_bytes
            {
                return Err(TransferError::IntegrityMismatch(
                    "ManifestHeader mismatch".into(),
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
            "unexpected extra manifest record".into(),
        ))
    }

    fn process_dir_record(&mut self, body: &[u8]) -> Result<(), TransferError> {
        let rec: ManifestDirRecord = decode_manifest_rec(body)?;
        let rel = ValidatedRelPath::parse(&rec.path, self.max_depth)?;
        check_order_and_parent(
            self.dirs.last().map(ValidatedRelPath::as_str),
            &rel,
            &self.dir_exact_set,
            "directory",
        )?;
        let ckey = normalized_collision_path(&rel);
        let exact_key = rel.as_str().to_owned();
        let (c_perm, c_overlap) = hashset_insert_budget(&self.collision_set, ckey.capacity());
        let (d_perm, d_overlap) = hashset_insert_budget(&self.dir_exact_set, exact_key.capacity());
        self.grow_scratch(c_perm + d_perm)?;
        {
            let _rehash = self.try_transient(c_overlap.max(d_overlap))?;
            if !self.collision_set.insert(ckey) {
                return Err(TransferError::InvalidFileName(
                    "case or Unicode D145 directory collision in manifest".into(),
                ));
            }
            self.dir_exact_set.insert(exact_key);
        }

        let dir_max = usize::try_from(self.offer.dir_count).unwrap_or(usize::MAX);
        let vec_growth = plan_vec_growth(self.dirs.len(), self.dirs.capacity(), dir_max);
        let overlap =
            vec_realloc_overlap_bytes::<ValidatedRelPath>(self.dirs.capacity(), vec_growth);
        self.grow_retained(
            rel.capacity_bytes() + vec_growth.saturating_mul(size_of::<ValidatedRelPath>()),
        )?;
        if vec_growth > 0 {
            let _realloc = self.try_transient(overlap)?;
            self.dirs.reserve_exact(vec_growth);
        }
        self.dirs.push(rel);
        Ok(())
    }

    fn process_file_record(&mut self, body: &[u8]) -> Result<(), TransferError> {
        let rec: ManifestFileRecord = decode_manifest_rec(body)?;
        let rel = ValidatedRelPath::parse(&rec.path, self.max_depth)?;
        check_order_and_parent(
            self.files.last().map(|f| f.path.as_str()),
            &rel,
            &self.dir_exact_set,
            "file",
        )?;
        let ckey = normalized_collision_path(&rel);
        let (c_perm, c_overlap) = hashset_insert_budget(&self.collision_set, ckey.capacity());
        self.grow_scratch(c_perm)?;
        {
            let _rehash = self.try_transient(c_overlap)?;
            if !self.collision_set.insert(ckey) {
                return Err(TransferError::InvalidFileName(
                    "case, Unicode D145, or file/dir prefix collision in manifest".into(),
                ));
            }
        }
        self.accumulated_bytes = self
            .accumulated_bytes
            .checked_add(rec.size)
            .ok_or_else(|| {
                TransferError::InvalidFileName("manifest total_bytes overflow".into())
            })?;
        if self.accumulated_bytes > self.offer.total_bytes {
            return Err(TransferError::IntegrityMismatch(
                "manifest file sizes exceed FolderOffer.total_bytes".into(),
            ));
        }
        let file_max = usize::try_from(self.offer.file_count).unwrap_or(usize::MAX);
        let vec_growth = plan_vec_growth(self.files.len(), self.files.capacity(), file_max);
        let overlap =
            vec_realloc_overlap_bytes::<ManifestFileEntry>(self.files.capacity(), vec_growth);
        self.grow_retained(
            rel.capacity_bytes() + 32 + vec_growth.saturating_mul(size_of::<ManifestFileEntry>()),
        )?;
        if vec_growth > 0 {
            let _realloc = self.try_transient(overlap)?;
            self.files.reserve_exact(vec_growth);
        }
        self.files.push(ManifestFileEntry {
            path: rel,
            size: rec.size,
        });
        Ok(())
    }

    fn grow_retained(&mut self, add: usize) -> Result<(), TransferError> {
        self.retained_tracked = self.retained_tracked.saturating_add(add);
        grow_permit_to(&mut self.retained_permit, self.retained_tracked)
    }

    fn grow_scratch(&mut self, add: usize) -> Result<(), TransferError> {
        self.scratch_tracked = self.scratch_tracked.saturating_add(add);
        grow_permit_to(&mut self.scratch_permit, self.scratch_tracked)
    }

    fn try_transient(&self, bytes: usize) -> Result<Option<ManifestMemoryPermit>, TransferError> {
        (bytes > 0)
            .then(|| self.budgets.try_reserve_manifest_memory(bytes))
            .transpose()
    }
}
