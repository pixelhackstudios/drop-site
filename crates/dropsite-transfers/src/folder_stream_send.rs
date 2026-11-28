use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dropsite_protocol::{
    FileStreamHeader, FolderDataHeader, FolderTreeRootHasher, MAX_FILE_STREAM_HEADER_BYTES,
    MAX_FOLDER_DATA_HEADER_BYTES, PROTOCOL_VERSION_V2, TransferId, encode_cde_bounded,
};

use crate::bao_slab::{
    BlockingIoTracker, DEFAULT_SLAB_BYTES, SENDER_PREP_BUFFER_BYTES, SENDER_STREAM_BUFFER_BYTES,
    SlabStreamWriter, StreamIoFaultHooks,
};
use crate::bao_stream::DiskBackedOutboard;
use crate::bao_stream_shared::{encode_large_file_bao_into_slab, encode_small_file_bao_into_slab};
use crate::source_dir_pin::{DirHandleCache, ScannedFolderPlan};
use crate::{
    BufferPoolPermit, FreeSpaceProvider, ResourceBudgetManager, TransferDataSink, TransferError,
    expected_outboard_bytes, same_filesystem,
};

/// Optional progress hooks for Slice 3 liveness heartbeats during lazy prep and post-stream audit.
pub struct FolderSendProgress {
    pub payload_bytes_sent: Arc<AtomicU64>,
    pub prep_entry_index: Arc<AtomicU64>,
    pub prep_file_hashed_bytes: Arc<AtomicU64>,
    pub entries_audited: Arc<AtomicU64>,
}

impl Default for FolderSendProgress {
    fn default() -> Self {
        Self {
            payload_bytes_sent: Arc::new(AtomicU64::new(0)),
            prep_entry_index: Arc::new(AtomicU64::new(0)),
            prep_file_hashed_bytes: Arc::new(AtomicU64::new(0)),
            entries_audited: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// Stream every file in `plan` in canonical manifest order over a single `STREAM_KIND_FOLDER_DATA`
/// stream using shared Bao primitives (`P1-07`), separating logical payload progress from wire/Bao
/// overhead, and executing a full post-stream source tree audit BEFORE `sink.finish()` (`P1-03`).
#[allow(clippy::too_many_arguments)]
pub async fn stream_send_folder_verified<S: TransferDataSink>(
    plan: Arc<ScannedFolderPlan>,
    transfer_id: TransferId,
    sink: &mut S,
    budgets: ResourceBudgetManager,
    free_space: Arc<dyn FreeSpaceProvider>,
    receive_dir_for_fs_check: Option<std::path::PathBuf>,
    stream_buf_permit: BufferPoolPermit,
    cancel: Arc<AtomicBool>,
    progress: FolderSendProgress,
    io_tracker: Arc<BlockingIoTracker>,
    hooks: StreamIoFaultHooks,
) -> Result<[u8; 32], TransferError> {
    if stream_buf_permit.bytes() < SENDER_STREAM_BUFFER_BYTES {
        return Err(TransferError::BudgetExceeded(format!(
            "folder sender stream buffer permit {} < {SENDER_STREAM_BUFFER_BYTES}",
            stream_buf_permit.bytes()
        )));
    }
    let buf_permit = Arc::new(stream_buf_permit);
    let wire_counter = Arc::new(AtomicU64::new(0));
    let mut slab_writer = SlabStreamWriter::new(sink, DEFAULT_SLAB_BYTES, cancel.clone(), wire_counter);

    let data_hdr = FolderDataHeader { version: PROTOCOL_VERSION_V2, transfer_id };
    write_framed_cbor(&mut slab_writer, &data_hdr, MAX_FOLDER_DATA_HEADER_BYTES).await?;

    let mut tree_hasher = FolderTreeRootHasher::new(&plan.manifest_hash());
    let mut dir_cache = DirHandleCache::new();
    let mut small_buf = Vec::new();
    let mut logical_sent = 0u64;

    for idx in 0..plan.files().len() {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let expected_size = plan.files()[idx].size;
        let ob_bytes = expected_outboard_bytes(expected_size);
        let (mut src_file, src_permit) = plan.open_verified_file(idx, &mut dir_cache, &budgets)?;

        let file_root = if ob_bytes == 0 {
            small_buf.clear();
            small_buf.resize(expected_size as usize, 0);
            if expected_size > 0 {
                src_file
                    .read_exact(&mut small_buf)
                    .map_err(|e| TransferError::SourceMutated(format!("small file read failed: {e}")))?;
            }
            let mut extra = [0u8; 1];
            if src_file.read(&mut extra).unwrap_or(0) != 0 {
                return Err(TransferError::SourceMutated("small file grew during read".into()));
            }
            plan.verify_open_file_unchanged(idx, &src_file)?;
            drop(src_file);
            drop(src_permit);

            let root = *blake3::hash(&small_buf).as_bytes();
            let fhdr = FileStreamHeader { entry_index: idx as u64, size: expected_size, bao_root: root };
            write_framed_cbor(&mut slab_writer, &fhdr, MAX_FILE_STREAM_HEADER_BYTES).await?;
            encode_small_file_bao_into_slab(&small_buf, root, &mut slab_writer, &cancel).await?;
            root
        } else {
            progress.prep_entry_index.store(idx as u64, Ordering::Relaxed);
            progress.prep_file_hashed_bytes.store(0, Ordering::Relaxed);
            let fs_clone = free_space.clone();
            let recv_check = receive_dir_for_fs_check.clone();
            let (avail_bytes, avail_inodes, share_fs) = tokio::task::spawn_blocking(move || {
                let tmp = std::env::temp_dir();
                let ab = fs_clone.available_bytes(&tmp)?;
                let ai = fs_clone.available_inodes(&tmp);
                let sf = recv_check.as_deref().is_some_and(|r| same_filesystem(&tmp, r));
                Ok::<(u64, Option<u64>, bool), TransferError>((ab, ai, sf))
            })
            .await
            .map_err(|e| TransferError::Io(format!("outboard space check failed: {e}")))??;
            let ob_space = budgets.try_reserve_outboard_with_space_and_inodes(
                ob_bytes, avail_bytes, avail_inodes, share_fs,
            )?;
            let ob_file_permit = budgets.try_acquire_open_file()?;
            let src_clone_permit = budgets.try_acquire_open_file()?;
            let prep_buf_permit = budgets.try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)?;
            let hash_permit = budgets.try_acquire_hash_worker()?;

            let file_for_prep = src_file
                .try_clone()
                .map_err(|e| TransferError::Io(format!("clone file for prep failed: {e}")))?;
            let cancel_prep = cancel.clone();
            let hashed_prep = progress.prep_file_hashed_bytes.clone();
            let prep_tok = io_tracker.begin();
            let outboard = tokio::task::spawn_blocking(move || {
                let _tok = prep_tok;
                DiskBackedOutboard::build_from_open_file(
                    &file_for_prep, expected_size, &cancel_prep, &hashed_prep, Some(ob_space),
                    ob_file_permit, src_clone_permit, prep_buf_permit, hash_permit,
                )
            })
            .await
            .map_err(|e| TransferError::Io(format!("blocking outboard prep failed: {e}")))??;
            plan.verify_open_file_unchanged(idx, &src_file)?;

            let root = outboard.root();
            let fhdr = FileStreamHeader { entry_index: idx as u64, size: expected_size, bao_root: root };
            write_framed_cbor(&mut slab_writer, &fhdr, MAX_FILE_STREAM_HEADER_BYTES).await?;
            let stream_clone = src_file
                .try_clone()
                .map_err(|e| TransferError::Io(format!("clone file for stream failed: {e}")))?;
            let stream_clone_permit = budgets.try_acquire_open_file()?;
            encode_large_file_bao_into_slab(
                stream_clone, expected_size, outboard, &mut slab_writer, cancel.clone(),
                stream_clone_permit, buf_permit.clone(), io_tracker.clone(), hooks,
            )
            .await?;
            plan.verify_open_file_unchanged(idx, &src_file)?;
            drop(src_file);
            drop(src_permit);
            root
        };

        tree_hasher.push_file_root(&file_root);
        logical_sent = logical_sent.saturating_add(expected_size);
        progress.payload_bytes_sent.store(logical_sent, Ordering::Relaxed);
    }

    dir_cache.clear();
    slab_writer.flush().await?;

    let plan_audit = plan.clone();
    let budgets_audit = budgets.clone();
    let cancel_audit = cancel.clone();
    let audited_counter = progress.entries_audited.clone();
    let audit_tok = io_tracker.begin();
    tokio::task::spawn_blocking(move || {
        let _tok = audit_tok;
        plan_audit.audit_unchanged(&budgets_audit, &cancel_audit, |n| {
            audited_counter.store(n, Ordering::Relaxed);
        })
    })
    .await
    .map_err(|e| TransferError::Io(format!("blocking source tree audit failed: {e}")))??;

    sink.finish()?;
    Ok(tree_hasher.finalize())
}

async fn write_framed_cbor<S: TransferDataSink, T: serde::Serialize>(
    writer: &mut SlabStreamWriter<'_, S>,
    val: &T,
    max_bytes: usize,
) -> Result<(), TransferError> {
    let encoded = encode_cde_bounded(val, max_bytes)?;
    writer.write_all_buffered(&(encoded.len() as u32).to_be_bytes()).await?;
    writer.write_all_buffered(&encoded).await
}
