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

/// Progress hooks for Slice 3 liveness heartbeats during lazy prep, streaming, and audit.
/// Uses an even/odd seqlock (`prep_seq`) so `(entry_index, file_hashed_bytes)` snapshots are
/// strictly coherent without taking locks in the hashing hot path (`P2-3`).
pub struct FolderSendProgress {
    pub payload_bytes_sent: Arc<AtomicU64>,
    pub prep_seq: Arc<AtomicU64>,
    pub prep_entry_index: Arc<AtomicU64>,
    pub prep_file_hashed_bytes: Arc<AtomicU64>,
    pub entries_audited: Arc<AtomicU64>,
}

impl FolderSendProgress {
    /// Publish a coherent `(entry_index, file_hashed_bytes)` pair using the even/odd seqlock.
    pub fn publish_prep(&self, entry_index: u64, file_hashed_bytes: u64) {
        self.prep_seq.fetch_add(1, Ordering::Release);
        std::sync::atomic::fence(Ordering::Release);
        self.prep_entry_index.store(entry_index, Ordering::Relaxed);
        self.prep_file_hashed_bytes
            .store(file_hashed_bytes, Ordering::Relaxed);
        self.prep_seq.fetch_add(1, Ordering::Release);
    }

    /// Return a coherent `(entry_index, file_hashed_bytes)` snapshot once large-file prep has begun.
    pub fn snapshot_prep(&self) -> Option<(u64, u64)> {
        let s1 = self.prep_seq.load(Ordering::Acquire);
        if s1 == 0 || (s1 & 1) != 0 {
            return None;
        }
        let idx = self.prep_entry_index.load(Ordering::Relaxed);
        let hashed = self.prep_file_hashed_bytes.load(Ordering::Relaxed);
        std::sync::atomic::fence(Ordering::Acquire);
        let s2 = self.prep_seq.load(Ordering::Acquire);
        (s1 == s2).then_some((idx, hashed))
    }

    pub fn clone_handles(&self) -> Self {
        Self {
            payload_bytes_sent: self.payload_bytes_sent.clone(),
            prep_seq: self.prep_seq.clone(),
            prep_entry_index: self.prep_entry_index.clone(),
            prep_file_hashed_bytes: self.prep_file_hashed_bytes.clone(),
            entries_audited: self.entries_audited.clone(),
        }
    }
}

impl Default for FolderSendProgress {
    fn default() -> Self {
        Self {
            payload_bytes_sent: Arc::new(AtomicU64::new(0)),
            prep_seq: Arc::new(AtomicU64::new(0)),
            prep_entry_index: Arc::new(AtomicU64::new(0)),
            prep_file_hashed_bytes: Arc::new(AtomicU64::new(0)),
            entries_audited: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// Stream every file in `plan` in canonical manifest order over a single `STREAM_KIND_FOLDER_DATA`
/// stream using shared Bao primitives (`P1-07`), offloading all blocking FS opens/reads/audits to
/// `spawn_blocking`, reporting intermediate logical payload progress on large files, and executing
/// a full post-stream source tree audit BEFORE `sink.finish()` (`P1-03`, `P2`).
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
    let mut slab_writer =
        SlabStreamWriter::new(sink, DEFAULT_SLAB_BYTES, cancel.clone(), wire_counter);

    let data_hdr = FolderDataHeader {
        version: PROTOCOL_VERSION_V2,
        transfer_id,
    };
    write_framed_cbor(&mut slab_writer, &data_hdr, MAX_FOLDER_DATA_HEADER_BYTES).await?;
    // Flush FolderDataHeader immediately so receiver rendezvous never blocks behind file-0 Bao prep.
    slab_writer.flush().await?;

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

        let file_root = if ob_bytes == 0 {
            let plan_c = plan.clone();
            let budgets_c = budgets.clone();
            let read_tok = io_tracker.begin();
            let (next_cache, returned_buf, root) = tokio::task::spawn_blocking(move || {
                let _tok = read_tok;
                let (mut src_file, src_permit) =
                    plan_c.open_verified_file(idx, &mut dir_cache, &budgets_c)?;
                small_buf.clear();
                small_buf.resize(expected_size as usize, 0);
                if expected_size > 0 {
                    src_file.read_exact(&mut small_buf).map_err(|e| {
                        TransferError::SourceMutated(format!("small file read failed: {e}"))
                    })?;
                }
                let mut extra = [0u8; 1];
                if src_file.read(&mut extra).unwrap_or(0) != 0 {
                    return Err(TransferError::SourceMutated(
                        "small file grew during read".into(),
                    ));
                }
                plan_c.verify_open_file_unchanged(idx, &src_file)?;
                drop(src_file);
                drop(src_permit);
                let root = *blake3::hash(&small_buf).as_bytes();
                Ok::<_, TransferError>((dir_cache, small_buf, root))
            })
            .await
            .map_err(|e| TransferError::Io(format!("blocking small file read failed: {e}")))??;
            dir_cache = next_cache;
            small_buf = returned_buf;

            let fhdr = FileStreamHeader {
                entry_index: idx as u64,
                size: expected_size,
                bao_root: root,
            };
            write_framed_cbor(&mut slab_writer, &fhdr, MAX_FILE_STREAM_HEADER_BYTES).await?;
            encode_small_file_bao_into_slab(&small_buf, root, &mut slab_writer, &cancel).await?;
            root
        } else {
            progress.prep_seq.fetch_add(1, Ordering::Release);
            progress
                .prep_entry_index
                .store(idx as u64, Ordering::Relaxed);
            progress.prep_file_hashed_bytes.store(0, Ordering::Relaxed);
            progress.prep_seq.fetch_add(1, Ordering::Release);

            let plan_open = plan.clone();
            let budgets_open = budgets.clone();
            let fs_clone = free_space.clone();
            let recv_check = receive_dir_for_fs_check.clone();
            let open_tok = io_tracker.begin();
            let (next_cache, src_file, src_permit, avail_bytes, avail_inodes, share_fs) =
                tokio::task::spawn_blocking(move || {
                    let _tok = open_tok;
                    let (sf, sp) =
                        plan_open.open_verified_file(idx, &mut dir_cache, &budgets_open)?;
                    let tmp = std::env::temp_dir();
                    let ab = fs_clone.available_bytes(&tmp)?;
                    let ai = fs_clone.available_inodes(&tmp);
                    let same = recv_check
                        .as_deref()
                        .is_some_and(|r| same_filesystem(&tmp, r));
                    Ok::<_, TransferError>((dir_cache, sf, sp, ab, ai, same))
                })
                .await
                .map_err(|e| {
                    TransferError::Io(format!("blocking file open/space check failed: {e}"))
                })??;
            dir_cache = next_cache;

            let ob_space = budgets.try_reserve_outboard_with_space_and_inodes(
                ob_bytes,
                avail_bytes,
                avail_inodes,
                share_fs,
            )?;
            let ob_file_permit = budgets.try_acquire_open_file()?;
            let src_clone_permit = budgets.try_acquire_open_file()?;
            let prep_buf_permit = budgets.try_reserve_buffer_bytes(SENDER_PREP_BUFFER_BYTES)?;
            let hash_permit = budgets.try_acquire_hash_worker()?;

            let plan_prep = plan.clone();
            let budgets_prep = budgets.clone();
            let cancel_prep = cancel.clone();
            let hashed_prep = progress.prep_file_hashed_bytes.clone();
            let prep_tok = io_tracker.begin();
            let (src_file, src_permit, outboard, stream_clone, stream_clone_permit) =
                tokio::task::spawn_blocking(move || {
                    let _tok = prep_tok;
                    let ob = DiskBackedOutboard::build_from_open_file(
                        &src_file,
                        expected_size,
                        &cancel_prep,
                        &hashed_prep,
                        Some(ob_space),
                        ob_file_permit,
                        src_clone_permit,
                        prep_buf_permit,
                        hash_permit,
                    )?;
                    plan_prep.verify_open_file_unchanged(idx, &src_file)?;
                    let stream_clone_permit = budgets_prep.try_acquire_open_file()?;
                    let stream_clone = src_file.try_clone().map_err(|e| {
                        TransferError::Io(format!("clone file for stream failed: {e}"))
                    })?;
                    Ok::<_, TransferError>((
                        src_file,
                        src_permit,
                        ob,
                        stream_clone,
                        stream_clone_permit,
                    ))
                })
                .await
                .map_err(|e| TransferError::Io(format!("blocking outboard prep failed: {e}")))??;

            let root = outboard.root();
            let fhdr = FileStreamHeader {
                entry_index: idx as u64,
                size: expected_size,
                bao_root: root,
            };
            write_framed_cbor(&mut slab_writer, &fhdr, MAX_FILE_STREAM_HEADER_BYTES).await?;
            encode_large_file_bao_into_slab(
                stream_clone,
                expected_size,
                outboard,
                &mut slab_writer,
                cancel.clone(),
                stream_clone_permit,
                buf_permit.clone(),
                io_tracker.clone(),
                hooks,
                Some((progress.payload_bytes_sent.clone(), logical_sent)),
                bao_tree::ChunkRanges::all(),
            )
            .await?;

            let plan_post = plan.clone();
            let verify_tok = io_tracker.begin();
            tokio::task::spawn_blocking(move || {
                let _tok = verify_tok;
                plan_post.verify_open_file_unchanged(idx, &src_file)?;
                drop(src_file);
                drop(src_permit);
                Ok::<_, TransferError>(())
            })
            .await
            .map_err(|e| TransferError::Io(format!("blocking post-stream verify failed: {e}")))??;
            root
        };

        tree_hasher.push_file_root(&file_root);
        logical_sent = logical_sent.saturating_add(expected_size);
        progress
            .payload_bytes_sent
            .store(logical_sent, Ordering::Relaxed);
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
    writer
        .write_all_buffered(&(encoded.len() as u32).to_be_bytes())
        .await?;
    writer.write_all_buffered(&encoded).await
}
