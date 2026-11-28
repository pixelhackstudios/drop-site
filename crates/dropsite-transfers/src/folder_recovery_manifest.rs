use std::io::{Read, Write};

use cap_std::fs::Dir;
use dropsite_protocol::{
    BAO_CHUNK_GROUP_LOG, FolderTreeRootHasher, MAX_MANIFEST_CHUNK_BYTES, TransferId,
};

use crate::folder_confinement::{STAGED_MANIFEST_NAME, STAGED_MANIFEST_TMP_NAME};
use crate::folder_durability::FolderFinalizationRecord;
use crate::folder_manifest::{
    BudgetedFolderManifest, CanonicalManifestEncoder, StreamingManifestDecoder,
    ValidatedFolderOffer,
};
use crate::platform::{
    DurabilityLevel, combine_durability, open_child_file_create_new_nofollow,
    open_child_file_nofollow, sync_dir_handle, sync_file_durable_level,
};
use crate::{ResourceBudgetManager, TransferError, ValidatedFileName};

/// Verified, budget-owned recovery manifest loaded from `manifest.cbor` (`P1-02`, `P1-03`).
/// Every field, path, ordering rule, collision rule, canonical `manifest_hash`, and aggregate
/// `tree_root` has been cryptographically verified against `finalize.cbor` before construction.
pub(crate) struct VerifiedRecoveryManifest {
    pub manifest: BudgetedFolderManifest,
    pub file_roots: Vec<[u8; 32]>,
}

/// Stream the canonical manifest representation followed by raw 32-byte per-file `bao_root`s
/// directly to `manifest.tmp`, sync, and atomically rename to `manifest.cbor` (`P1-02`, `P1-06`).
///
/// Reuses `CanonicalManifestEncoder` with bounded `48 KiB` chunks under `ResourceBudgetManager`
/// — zero duplicated path vectors and zero contiguous full-manifest buffer allocation.
pub fn persist_recovery_manifest(
    transfer_dir: &Dir,
    manifest: &BudgetedFolderManifest,
    file_roots: &[[u8; 32]],
    budgets: &ResourceBudgetManager,
) -> Result<DurabilityLevel, TransferError> {
    if file_roots.len() != manifest.files().len() {
        return Err(TransferError::IntegrityMismatch("file_roots length mismatch".into()));
    }
    let _ = transfer_dir.remove_file(STAGED_MANIFEST_TMP_NAME);
    let tmp_permit = budgets.try_acquire_open_file()?;
    let (mut tmp, _) = open_child_file_create_new_nofollow(transfer_dir, STAGED_MANIFEST_TMP_NAME, None)
        .map_err(|e| TransferError::Io(format!("create manifest.tmp failed: {e}")))?;

    let mut enc = CanonicalManifestEncoder::new(
        manifest.root_name(),
        manifest.dirs(),
        manifest.files(),
        budgets.clone(),
        MAX_MANIFEST_CHUNK_BYTES,
    )?;
    while let Some(chunk) = enc.next_chunk()? {
        tmp.write_all(chunk.data())
            .map_err(|e| TransferError::Io(format!("write manifest.tmp chunk failed: {e}")))?;
        drop(chunk);
    }
    if enc.emitted_bytes() != manifest.manifest_bytes()
        || enc.finalize_hash() != manifest.manifest_hash()
    {
        return Err(TransferError::IntegrityMismatch(
            "streamed recovery manifest diverged from canonical manifest commitment".into(),
        ));
    }
    drop(enc);

    // Stream raw 32-byte per-file roots via a fixed 4 KiB stack buffer (zero heap allocation).
    let mut root_buf = [0u8; 4096];
    let mut off = 0usize;
    for root in file_roots {
        if off + 32 > root_buf.len() {
            tmp.write_all(&root_buf[..off])
                .map_err(|e| TransferError::Io(format!("write manifest.tmp roots failed: {e}")))?;
            off = 0;
        }
        root_buf[off..off + 32].copy_from_slice(root);
        off += 32;
    }
    if off > 0 {
        tmp.write_all(&root_buf[..off])
            .map_err(|e| TransferError::Io(format!("write manifest.tmp roots failed: {e}")))?;
    }

    let d_file = sync_file_durable_level(&tmp)?;
    drop(tmp);
    drop(tmp_permit);

    transfer_dir
        .rename(STAGED_MANIFEST_TMP_NAME, transfer_dir, STAGED_MANIFEST_NAME)
        .map_err(|e| TransferError::Io(format!("atomic replace manifest.cbor failed: {e}")))?;
    let _sync_permit = budgets.try_acquire_open_file()?;
    let d_dir = sync_dir_handle(transfer_dir)?;
    Ok(combine_durability(d_file, d_dir))
}

/// Treat persisted `finalize.cbor` and `manifest.cbor` as untrusted until validated (`P1-02`, `P1-03`).
///
/// Validates staging-key association, root/attempted names, entry and byte limits, streams
/// `manifest.cbor` through `StreamingManifestDecoder` under `budgets` (recomputing and verifying
/// the canonical `manifest_hash`, every `ValidatedRelPath`, canonical ordering, parent existence,
/// D145 collisions, counts, and sizes), then verifies the trailing per-file `bao_root`s against
/// `record.tree_root` and exact EOF before returning.
pub(crate) fn load_and_verify_recovery_manifest(
    transfer_dir: &Dir,
    staging_key: &str,
    record: &FolderFinalizationRecord,
    budgets: &ResourceBudgetManager,
) -> Result<VerifiedRecoveryManifest, TransferError> {
    if record.staging_key != staging_key {
        return Err(TransferError::Io(format!(
            "finalize.cbor staging_key `{}` does not match directory `{staging_key}`",
            record.staging_key
        )));
    }
    let root_name = ValidatedFileName::parse(&record.desired_name).map_err(|e| {
        TransferError::Io(format!("invalid desired_name in finalize.cbor: {e}"))
    })?;
    let _ = ValidatedFileName::parse(&record.attempted_name).map_err(|e| {
        TransferError::Io(format!("invalid attempted_name in finalize.cbor: {e}"))
    })?;
    let cfg = budgets.config();
    let total_entries = record
        .dir_count
        .checked_add(record.file_count)
        .ok_or_else(|| TransferError::Io("finalize.cbor entry count overflow".into()))?;
    if total_entries > cfg.max_folder_entries {
        return Err(TransferError::Io(format!(
            "finalize.cbor entry count {total_entries} exceeds max_folder_entries ({})",
            cfg.max_folder_entries
        )));
    }
    if record.manifest_bytes == 0 || record.manifest_bytes > cfg.max_manifest_bytes as u64 {
        return Err(TransferError::Io(format!(
            "finalize.cbor manifest_bytes {} out of bounds (1..={})",
            record.manifest_bytes, cfg.max_manifest_bytes
        )));
    }
    let roots_bytes = record
        .file_count
        .checked_mul(32)
        .ok_or_else(|| TransferError::Io("finalize.cbor file_roots byte overflow".into()))?;
    let expected_file_len = record
        .manifest_bytes
        .checked_add(roots_bytes)
        .ok_or_else(|| TransferError::Io("manifest.cbor expected size overflow".into()))?;

    let file_permit = budgets.try_acquire_open_file()?;
    let (mut file, ev) = open_child_file_nofollow(transfer_dir, STAGED_MANIFEST_NAME, None, false)
        .map_err(|e| TransferError::Io(format!("open manifest.cbor failed: {e}")))?;
    if ev.size != expected_file_len {
        return Err(TransferError::Io(format!(
            "manifest.cbor length {} contradicts finalize.cbor expected {} bytes",
            ev.size, expected_file_len
        )));
    }

    let offer = ValidatedFolderOffer {
        transfer_id: TransferId([0u8; 16]),
        root_name,
        file_count: record.file_count,
        dir_count: record.dir_count,
        total_bytes: record.total_bytes,
        manifest_bytes: record.manifest_bytes,
        manifest_hash: record.manifest_hash,
        chunk_group_log: BAO_CHUNK_GROUP_LOG,
        offer_commitment: [0u8; 32],
    };
    let mut decoder = StreamingManifestDecoder::new(offer, budgets.clone())?;
    let buf_len = (record.manifest_bytes as usize).min(MAX_MANIFEST_CHUNK_BYTES);
    let read_buf_permit = budgets.try_reserve_manifest_memory(buf_len)?;
    let mut buf = vec![0u8; buf_len];

    let mut remaining = record.manifest_bytes;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..want])
            .map_err(|e| TransferError::Io(format!("read manifest.cbor canonical section failed: {e}")))?;
        decoder.push_chunk(&buf[..want]).map_err(|e| {
            TransferError::Io(format!("corrupt recovery manifest.cbor rejected: {e}"))
        })?;
        remaining -= want as u64;
    }
    drop(buf);
    drop(read_buf_permit);

    let manifest = decoder.finish().map_err(|e| {
        TransferError::Io(format!(
            "recovery manifest.cbor commitment verification failed: {e}"
        ))
    })?;

    // Per-file 32-byte root storage is already reserved inside `manifest`'s retained permit headroom.
    let file_count = usize::try_from(record.file_count)
        .map_err(|_| TransferError::Io("recovery file_count exceeds usize".into()))?;
    let mut file_roots = Vec::with_capacity(file_count);
    let mut tree_hasher = FolderTreeRootHasher::new(&record.manifest_hash);
    let mut root_chunk = [0u8; 32];
    for _ in 0..file_count {
        file.read_exact(&mut root_chunk)
            .map_err(|e| TransferError::Io(format!("read manifest.cbor file_root failed: {e}")))?;
        tree_hasher.push_file_root(&root_chunk);
        file_roots.push(root_chunk);
    }
    let mut trailing = [0u8; 1];
    if file
        .read(&mut trailing)
        .map_err(|e| TransferError::Io(format!("verify manifest.cbor EOF failed: {e}")))?
        != 0
    {
        return Err(TransferError::Io(
            "manifest.cbor contains unexpected trailing bytes".into(),
        ));
    }
    drop(file);
    drop(file_permit);

    if tree_hasher.finalize() != record.tree_root {
        return Err(TransferError::Io(
            "recovery manifest.cbor file_roots contradict finalize.cbor tree_root".into(),
        ));
    }
    Ok(VerifiedRecoveryManifest { manifest, file_roots })
}
