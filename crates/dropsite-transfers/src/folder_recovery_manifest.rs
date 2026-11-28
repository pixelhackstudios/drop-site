use std::io::{Read, Write};

use cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};

use crate::folder_confinement::{STAGED_MANIFEST_NAME, STAGED_MANIFEST_TMP_NAME};
use crate::folder_manifest::BudgetedFolderManifest;
use crate::platform::{
    DurabilityLevel, combine_durability, sync_dir_handle, sync_file_durable_level,
};
use crate::TransferError;

/// Persisted receiver-side recovery manifest (`manifest.cbor`) mapping canonical directories and
/// files to their verified sizes and per-file `bao_root`s (`INV-FS-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRecoveryManifest {
    pub root_name: String,
    pub dirs: Vec<String>,
    pub files: Vec<FolderRecoveryFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRecoveryFileEntry {
    pub path: String,
    pub size: u64,
    #[serde(with = "serde_bytes")]
    pub bao_root: [u8; 32],
}

pub fn persist_recovery_manifest(
    transfer_dir: &Dir,
    manifest: &BudgetedFolderManifest,
    file_roots: &[[u8; 32]],
) -> Result<DurabilityLevel, TransferError> {
    if file_roots.len() != manifest.files().len() {
        return Err(TransferError::IntegrityMismatch("file_roots length mismatch".into()));
    }
    let rec = FolderRecoveryManifest {
        root_name: manifest.root_name().as_str().to_owned(),
        dirs: manifest.dirs().iter().map(|d| d.as_str().to_owned()).collect(),
        files: manifest
            .files()
            .iter()
            .zip(file_roots.iter())
            .map(|(f, r)| FolderRecoveryFileEntry {
                path: f.path.as_str().to_owned(),
                size: f.size,
                bao_root: *r,
            })
            .collect(),
    };
    let mut encoded = Vec::new();
    ciborium::into_writer(&rec, &mut encoded)
        .map_err(|e| TransferError::Io(format!("encode manifest.cbor failed: {e}")))?;
    let _ = transfer_dir.remove_file(STAGED_MANIFEST_TMP_NAME);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp = transfer_dir
        .open_with(STAGED_MANIFEST_TMP_NAME, &opts)
        .map_err(|e| TransferError::Io(format!("create manifest.tmp failed: {e}")))?
        .into_std();
    tmp.write_all(&encoded)
        .map_err(|e| TransferError::Io(format!("write manifest.tmp failed: {e}")))?;
    let d_file = sync_file_durable_level(&tmp)?;
    drop(tmp);
    transfer_dir
        .rename(STAGED_MANIFEST_TMP_NAME, transfer_dir, STAGED_MANIFEST_NAME)
        .map_err(|e| TransferError::Io(format!("atomic replace manifest.cbor failed: {e}")))?;
    let d_dir = sync_dir_handle(transfer_dir)?;
    Ok(combine_durability(d_file, d_dir))
}

pub(crate) fn load_recovery_manifest_bounded(
    transfer_dir: &Dir,
    max_bytes: usize,
) -> Result<FolderRecoveryManifest, TransferError> {
    let f = transfer_dir
        .open(STAGED_MANIFEST_NAME)
        .map_err(|e| TransferError::Io(format!("open manifest.cbor failed: {e}")))?
        .into_std();
    let mut bytes = Vec::new();
    f.take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| TransferError::Io(format!("read manifest.cbor failed: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(TransferError::Io(format!(
            "manifest.cbor exceeds maximum bounded size ({max_bytes} bytes)"
        )));
    }
    ciborium::from_reader(bytes.as_slice())
        .map_err(|e| TransferError::Io(format!("decode manifest.cbor failed: {e}")))
}
