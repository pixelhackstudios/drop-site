use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::cbor::encode_cde_bounded;
use crate::folder_transfer::FolderOffer;
use crate::{MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION_V2, ProtocolError, TransferId};

pub const MAX_MANIFEST_CHUNK_BYTES: usize = 48 * 1024;
pub const MAX_MANIFEST_RECORD_BYTES: usize = 4608;
pub const MAX_FOLDER_DATA_HEADER_BYTES: usize = 1024;
pub const MAX_FILE_STREAM_HEADER_BYTES: usize = 1024;

pub const MIN_PHASE_DEADLINE_SECS: u64 = 60;
pub const MAX_MANIFEST_DEADLINE_SECS: u64 = 300;
pub const MAX_HEAVY_PHASE_DEADLINE_SECS: u64 = 600;

/// Bounded header at the start of `STREAM_KIND_FOLDER_DATA` (`0x07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDataHeader {
    pub version: u16,
    pub transfer_id: TransferId,
}

impl FolderDataHeader {
    pub fn validate_bounds(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION_V2 {
            return Err(ProtocolError::Violation(format!(
                "unsupported folder data header version {}",
                self.version
            )));
        }
        Ok(())
    }
}

/// Per-file framed header preceding each file's Bao 0.17 validated byte stream on `0x07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStreamHeader {
    pub entry_index: u64,
    pub size: u64,
    #[serde(with = "serde_bytes")]
    pub bao_root: [u8; 32],
}

/// Canonical manifest stream record types (length-prefixed canonical CBOR records).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestHeader {
    pub version: u16,
    pub root_name: String,
    pub dir_count: u64,
    pub file_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDirRecord {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileRecord {
    pub path: String,
    pub size: u64,
}

/// Deterministic offer commitment binding `FolderOffer` to the authenticated session `H_session`.
pub fn folder_offer_commitment(
    h_session: &[u8; 32],
    offer: &FolderOffer,
) -> Result<[u8; 32], ProtocolError> {
    offer.validate_bounds()?;
    let bytes = encode_cde_bounded(
        &(serde_bytes::Bytes::new(h_session), offer),
        MAX_CONTROL_FRAME_BYTES,
    )?;
    Ok(blake3::derive_key("dropsite-v1-folder-offer", &bytes))
}

pub fn verify_folder_offer_commitment(
    h_session: &[u8; 32],
    offer: &FolderOffer,
    received: &[u8; 32],
) -> Result<(), ProtocolError> {
    let expected = folder_offer_commitment(h_session, offer)?;
    if !bool::from(expected.ct_eq(received)) {
        return Err(ProtocolError::CryptoFailed(
            "folder offer_commitment mismatch".into(),
        ));
    }
    Ok(())
}

/// Incremental $O(1)$-RAM content commitment over `manifest_hash || bao_root_0..N`.
#[derive(Clone)]
pub struct FolderTreeRootHasher {
    hasher: blake3::Hasher,
}

impl FolderTreeRootHasher {
    pub fn new(manifest_hash: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key("dropsite-v1-folder-tree-root");
        hasher.update(manifest_hash);
        Self { hasher }
    }

    pub fn push_file_root(&mut self, bao_root: &[u8; 32]) {
        self.hasher.update(bao_root);
    }

    pub fn finalize(self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }
}

/// Overall phase deadline calculators bounding total time even under slow-drip liveness frames.
pub fn manifest_phase_deadline_secs(manifest_bytes: u64) -> u64 {
    (manifest_bytes / (64 * 1024)).clamp(MIN_PHASE_DEADLINE_SECS, MAX_MANIFEST_DEADLINE_SECS)
}

pub fn staging_phase_deadline_secs(dir_count: u64) -> u64 {
    (dir_count / 100).clamp(MIN_PHASE_DEADLINE_SECS, MAX_HEAVY_PHASE_DEADLINE_SECS)
}

pub fn audit_phase_deadline_secs(total_entries: u64) -> u64 {
    (total_entries / 200).clamp(MIN_PHASE_DEADLINE_SECS, MAX_HEAVY_PHASE_DEADLINE_SECS)
}

pub fn finalize_phase_deadline_secs(dir_count: u64) -> u64 {
    (dir_count.saturating_add(1) / 50).clamp(MIN_PHASE_DEADLINE_SECS, MAX_HEAVY_PHASE_DEADLINE_SECS)
}
