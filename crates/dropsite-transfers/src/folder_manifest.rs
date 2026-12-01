use std::mem::size_of;

use dropsite_protocol::{FolderOffer, TransferId, folder_offer_commitment};
use icu_casemap::CaseMapperBorrowed;
use icu_normalizer::DecomposingNormalizerBorrowed;

use crate::{
    ManifestMemoryPermit, TransferBudgetConfig, TransferError, ValidatedFileName, ValidatedRelPath,
};

pub use crate::folder_manifest_accounting::FIXED_DECODE_SCRATCH_BYTES;
pub use crate::folder_manifest_decode::StreamingManifestDecoder;
pub use crate::folder_manifest_encode::{
    BudgetedManifestChunk, CanonicalManifestEncoder, ENCODER_SCRATCH_BYTES, compute_manifest_digest,
};

pub(crate) fn new_manifest_hasher() -> blake3::Hasher {
    blake3::Hasher::new_derive_key("dropsite-v1-folder-manifest")
}

/// Pinned, versioned Unicode canonical caseless matching policy (`PROTOCOL.md` §6.2).
/// Implemented via official Unicode Consortium ICU4X `2.4.0` (Unicode 18.0.0) without custom tables.
pub const UNICODE_CASEFOLD_POLICY_VERSION: &str = "Unicode-18.0.0-D145-ICU4X-2.4.0";

/// Unicode Standard §3.13 D145 Canonical Caseless Matching key: `NFD(toCasefold(NFD(segment)))`.
/// Portable D145 folding is a cross-platform collision guard; exclusive destination creation
/// (`create_new`) remains a mandatory second line of defense against OS-specific locale tables.
pub fn canonical_caseless_key(segment: &str) -> String {
    let nfd = DecomposingNormalizerBorrowed::new_nfd();
    let cm = CaseMapperBorrowed::new();
    let nfd_first = nfd.normalize(segment);
    let folded = cm.fold_string(&nfd_first);
    nfd.normalize(&folded).into_owned()
}

pub fn normalized_collision_path(rel_path: &ValidatedRelPath) -> String {
    let mut out = String::with_capacity(rel_path.as_str().len());
    for (idx, seg) in rel_path.segments().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(&canonical_caseless_key(seg));
    }
    out.shrink_to_fit();
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFileEntry {
    pub path: ValidatedRelPath,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalFolderManifest {
    pub root_name: ValidatedFileName,
    pub dirs: Vec<ValidatedRelPath>,
    pub files: Vec<ManifestFileEntry>,
    pub total_bytes: u64,
    pub manifest_bytes: u64,
    pub manifest_hash: [u8; 32],
}

/// Ownership-safe wrapper pairing a validated `CanonicalFolderManifest` with the single
/// `ManifestMemoryPermit` accounting for its retained heap working set (`INV-PERF-02`, `P1-02`).
///
/// Intentionally does NOT implement `Clone` and does not expose owned extraction of its inner
/// manifest or permit, preventing callers from duplicating or dropping permits early.
#[derive(Debug)]
pub struct BudgetedFolderManifest {
    manifest: CanonicalFolderManifest,
    _permit: ManifestMemoryPermit,
}

impl BudgetedFolderManifest {
    pub(crate) fn new(manifest: CanonicalFolderManifest, permit: ManifestMemoryPermit) -> Self {
        Self {
            manifest,
            _permit: permit,
        }
    }

    pub fn root_name(&self) -> &ValidatedFileName {
        &self.manifest.root_name
    }

    pub fn dirs(&self) -> &[ValidatedRelPath] {
        &self.manifest.dirs
    }

    pub fn files(&self) -> &[ManifestFileEntry] {
        &self.manifest.files
    }

    pub fn total_bytes(&self) -> u64 {
        self.manifest.total_bytes
    }

    pub fn manifest_bytes(&self) -> u64 {
        self.manifest.manifest_bytes
    }

    pub fn manifest_hash(&self) -> [u8; 32] {
        self.manifest.manifest_hash
    }

    /// Bytes currently reserved against `ResourceBudgetManager::reserved_manifest_memory_bytes`.
    pub fn accounted_bytes(&self) -> usize {
        self._permit.bytes()
    }

    /// Calculated retained heap capacity summed across stored vectors and path strings (excludes
    /// future `bao_roots` headroom, allocator metadata, and transient decode/rehash peaks; distinct
    /// from allocator-instrumented peak heap and OS process RSS) (`P2-02`).
    pub fn calculated_retained_bytes(&self) -> usize {
        let dir_strs: usize = self.manifest.dirs.iter().map(|d| d.capacity_bytes()).sum();
        let file_strs: usize = self
            .manifest
            .files
            .iter()
            .map(|f| f.path.capacity_bytes())
            .sum();
        self.manifest.root_name.capacity_bytes()
            + self.manifest.dirs.capacity() * size_of::<ValidatedRelPath>()
            + dir_strs
            + self.manifest.files.capacity() * size_of::<ManifestFileEntry>()
            + file_strs
    }
}

/// Validated pre-consent folder offer metadata (`INV-FS-01`, `INV-PERF-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFolderOffer {
    pub transfer_id: TransferId,
    pub root_name: ValidatedFileName,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    pub manifest_bytes: u64,
    pub manifest_hash: [u8; 32],
    pub chunk_group_log: u8,
    pub offer_commitment: [u8; 32],
}

impl ValidatedFolderOffer {
    pub fn validate(
        h_session: &[u8; 32],
        offer: &FolderOffer,
        cfg: &TransferBudgetConfig,
    ) -> Result<Self, TransferError> {
        offer.validate_bounds()?;
        let root_name = ValidatedFileName::parse(&offer.root_name)?;
        let total_entries = offer.total_entries()?;
        if total_entries > cfg.max_folder_entries {
            return Err(TransferError::BudgetExceeded(format!(
                "folder entry count {total_entries} exceeds max_folder_entries ({})",
                cfg.max_folder_entries
            )));
        }
        if offer.manifest_bytes > cfg.max_manifest_bytes as u64 {
            return Err(TransferError::BudgetExceeded(format!(
                "folder manifest_bytes {} exceeds max_manifest_bytes ({})",
                offer.manifest_bytes, cfg.max_manifest_bytes
            )));
        }
        let offer_commitment = folder_offer_commitment(h_session, offer)?;
        Ok(Self {
            transfer_id: offer.transfer_id,
            root_name,
            file_count: offer.file_count,
            dir_count: offer.dir_count,
            total_bytes: offer.total_bytes,
            manifest_bytes: offer.manifest_bytes,
            manifest_hash: offer.manifest_hash,
            chunk_group_log: offer.chunk_group_log,
            offer_commitment,
        })
    }
}
