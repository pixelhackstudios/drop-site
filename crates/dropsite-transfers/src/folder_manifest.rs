use dropsite_protocol::{
    FolderOffer, MAX_MANIFEST_RECORD_BYTES, ManifestDirRecord, ManifestFileRecord, ManifestHeader,
    PROTOCOL_VERSION_V2, TransferId, encode_cde_bounded, folder_offer_commitment,
};
use icu_casemap::CaseMapperBorrowed;
use icu_normalizer::DecomposingNormalizerBorrowed;

use crate::{TransferBudgetConfig, TransferError, ValidatedFileName, ValidatedRelPath};

pub use crate::folder_manifest_decode::StreamingManifestDecoder;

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
    let mut out = String::with_capacity(rel_path.as_str().len() + 16);
    for (idx, seg) in rel_path.segments().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(&canonical_caseless_key(seg));
    }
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

/// Encode a validated directory & file listing into the deterministic canonical manifest stream
/// and return `(canonical_bytes, manifest_hash)`.
pub fn encode_canonical_manifest(
    root_name: &ValidatedFileName,
    dirs: &[ValidatedRelPath],
    files: &[ManifestFileEntry],
    cfg: &TransferBudgetConfig,
) -> Result<(Vec<u8>, [u8; 32]), TransferError> {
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
    let mut out = Vec::new();
    let header = ManifestHeader {
        version: PROTOCOL_VERSION_V2,
        root_name: root_name.as_str().to_owned(),
        dir_count: dirs.len() as u64,
        file_count: files.len() as u64,
        total_bytes,
    };
    push_record(&mut out, &header, cfg.max_manifest_bytes)?;
    for d in dirs {
        push_record(
            &mut out,
            &ManifestDirRecord { path: d.as_str().to_owned() },
            cfg.max_manifest_bytes,
        )?;
    }
    for f in files {
        push_record(
            &mut out,
            &ManifestFileRecord { path: f.path.as_str().to_owned(), size: f.size },
            cfg.max_manifest_bytes,
        )?;
    }
    let hash = blake3::derive_key("dropsite-v1-folder-manifest", &out);
    Ok((out, hash))
}

fn push_record<T: serde::Serialize>(
    out: &mut Vec<u8>,
    rec: &T,
    max_total: usize,
) -> Result<(), TransferError> {
    let enc = encode_cde_bounded(rec, MAX_MANIFEST_RECORD_BYTES)?;
    let next_len = out
        .len()
        .checked_add(4)
        .and_then(|v| v.checked_add(enc.len()))
        .ok_or_else(|| TransferError::BudgetExceeded("manifest byte length overflow".into()))?;
    if next_len > max_total {
        return Err(TransferError::BudgetExceeded(format!(
            "encoded manifest exceeds max_manifest_bytes ({max_total})"
        )));
    }
    out.extend_from_slice(&(enc.len() as u32).to_be_bytes());
    out.extend_from_slice(&enc);
    Ok(())
}
