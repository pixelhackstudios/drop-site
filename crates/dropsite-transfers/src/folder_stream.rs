use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::{
    FileStreamHeader, FolderDataHeader, FolderTreeRootHasher, MAX_FILE_STREAM_HEADER_BYTES,
    MAX_FOLDER_DATA_HEADER_BYTES, TransferId, decode_canonical_bounded,
};

use crate::bao_slab::{
    BlockingIoTracker, DEFAULT_SLAB_BYTES, RECEIVER_STREAM_BUFFER_BYTES, SlabStreamReader,
    StreamIoFaultHooks,
};
use crate::bao_stream_shared::decode_file_bao_from_slab;
use crate::folder_confinement::StagedFolderTransfer;
use crate::folder_manifest::BudgetedFolderManifest;
use crate::platform::{DurabilityLevel, combine_durability};
use crate::source_dir_pin::DirHandleCache;
use crate::{BufferPoolPermit, ResourceBudgetManager, TransferDataSource, TransferError};

pub use crate::folder_stream_send::{FolderSendProgress, stream_send_folder_verified};

/// Result of verified folder data-stream reception across all canonical files.
///
/// **Slice 3 integration lifetime requirement:** `file_roots` (`32 * file_count` bytes) is
/// accounted within the owning `BudgetedFolderManifest`'s per-file headroom reservation. Callers
/// MUST keep the `BudgetedFolderManifest` alive until `file_roots` and finalization finish.
#[derive(Debug)]
pub struct FolderReceiveResult {
    pub tree_root: [u8; 32],
    pub file_roots: Vec<[u8; 32]>,
    pub files_durability: DurabilityLevel,
}

/// Receive and verify all canonical files from a single `STREAM_KIND_FOLDER_DATA` stream into
/// `staged_folder`, offloading all blocking filesystem opens/writes/syncs to `spawn_blocking`
/// tracked by `io_tracker`, using shared `decode_file_bao_from_slab`, and checking clean EOF once.
#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_folder_verified<S: TransferDataSource>(
    source: &mut S,
    expected_transfer_id: TransferId,
    manifest: &BudgetedFolderManifest,
    staged_folder: Arc<StagedFolderTransfer>,
    budgets: ResourceBudgetManager,
    stream_buf_permit: BufferPoolPermit,
    cancel: Arc<AtomicBool>,
    payload_bytes_received: Arc<AtomicU64>,
    io_tracker: Arc<BlockingIoTracker>,
    hooks: StreamIoFaultHooks,
) -> Result<FolderReceiveResult, TransferError> {
    if stream_buf_permit.bytes() < RECEIVER_STREAM_BUFFER_BYTES {
        return Err(TransferError::BudgetExceeded(format!(
            "folder receiver stream buffer permit {} < {RECEIVER_STREAM_BUFFER_BYTES}",
            stream_buf_permit.bytes()
        )));
    }
    let buf_permit = Arc::new(stream_buf_permit);
    let mut slab_reader = SlabStreamReader::new(source, DEFAULT_SLAB_BYTES, cancel.clone());
    let mut write_slab = Vec::with_capacity(DEFAULT_SLAB_BYTES);

    let data_hdr: FolderDataHeader =
        read_framed_cbor(&mut slab_reader, MAX_FOLDER_DATA_HEADER_BYTES).await?;
    data_hdr.validate_bounds()?;
    if data_hdr.transfer_id != expected_transfer_id {
        return Err(TransferError::IntegrityMismatch(
            "FolderDataHeader transfer_id mismatch".into(),
        ));
    }

    let mut tree_hasher = FolderTreeRootHasher::new(&manifest.manifest_hash());
    let mut file_roots = Vec::with_capacity(manifest.files().len());
    let mut dir_cache = DirHandleCache::new();
    let mut files_durability = DurabilityLevel::FullDirectoryAndFileSync;
    let mut payload_base = 0u64;

    for (idx, entry) in manifest.files().iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let fhdr: FileStreamHeader =
            read_framed_cbor(&mut slab_reader, MAX_FILE_STREAM_HEADER_BYTES).await?;
        if fhdr.entry_index != idx as u64 {
            return Err(TransferError::IntegrityMismatch(format!(
                "FileStreamHeader entry_index mismatch (expected {idx}, got {})",
                fhdr.entry_index
            )));
        }
        if fhdr.size != entry.size {
            return Err(TransferError::IntegrityMismatch(format!(
                "FileStreamHeader size mismatch at index {idx} (expected {}, got {})",
                entry.size, fhdr.size
            )));
        }
        let staged_c = staged_folder.clone();
        let rel_path = entry.path.clone();
        let budgets_c = budgets.clone();
        let open_tok = io_tracker.begin();
        let (next_cache, staged_file, file_permit) = tokio::task::spawn_blocking(move || {
            let _tok = open_tok;
            let (f, p) =
                staged_c.create_staged_file_exclusive(&rel_path, &mut dir_cache, &budgets_c)?;
            Ok::<_, TransferError>((dir_cache, f, p))
        })
        .await
        .map_err(|e| TransferError::Io(format!("blocking staged file create failed: {e}")))??;
        dir_cache = next_cache;

        let (next_reader, synced_file, returned_permit, file_dur) = decode_file_bao_from_slab(
            slab_reader,
            &mut write_slab,
            fhdr.bao_root,
            entry.size,
            staged_file,
            file_permit,
            cancel.clone(),
            &payload_bytes_received,
            payload_base,
            buf_permit.clone(),
            io_tracker.clone(),
            hooks,
        )
        .await?;
        slab_reader = next_reader;
        drop(synced_file);
        drop(returned_permit);

        files_durability = combine_durability(files_durability, file_dur);
        tree_hasher.push_file_root(&fhdr.bao_root);
        file_roots.push(fhdr.bao_root);
        payload_base = payload_base.saturating_add(entry.size);
    }

    dir_cache.clear();
    slab_reader.verify_clean_eof().await?;
    Ok(FolderReceiveResult {
        tree_root: tree_hasher.finalize(),
        file_roots,
        files_durability,
    })
}

async fn read_framed_cbor<S: TransferDataSource, T>(
    reader: &mut SlabStreamReader<'_, S>,
    max_bytes: usize,
) -> Result<T, TransferError>
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact_bytes(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(TransferError::IntegrityMismatch(format!(
            "stream CBOR header length {len} out of bounds (1..={max_bytes})"
        )));
    }
    let mut body = vec![0u8; len];
    reader.read_exact_bytes(&mut body).await?;
    Ok(decode_canonical_bounded(&body, max_bytes)?)
}
