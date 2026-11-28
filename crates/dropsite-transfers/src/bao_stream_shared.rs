use std::fs::File;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bao_tree::io::fsm::{ResponseDecoder, ResponseDecoderNext, encode_ranges_validated};
use bao_tree::io::outboard::{EmptyOutboard, PostOrderOutboard};
use bao_tree::io::{BaoContentItem, DecodeError, EncodeError};
use bao_tree::{BaoTree, ChunkRanges};
use bytes::Bytes;
use iroh_io::AsyncSliceReader;

use crate::bao_slab::{
    BlockingIoTracker, DEFAULT_SLAB_BYTES, OUTBOARD_SLAB_BYTES, SlabFileSliceReader,
    SlabStreamReader, SlabStreamWriter, StreamIoFaultHooks,
};
use crate::bao_stream::DiskBackedOutboard;
use crate::platform::{DurabilityLevel, sync_file_durable_level};
use crate::{
    BAO_BLOCK_SIZE, BufferPoolPermit, OpenFilePermit, OutboardSpacePermit, TransferDataSink,
    TransferDataSource, TransferError,
};

/// In-memory `AsyncSliceReader` for small files (`<= 16 KiB`) routed through `bao-tree 0.17`'s
/// own `encode_ranges_validated` with `EmptyOutboard` (`P1-07`: zero competing streaming engine).
struct BytesSliceReader(Bytes);

impl AsyncSliceReader for BytesSliceReader {
    async fn read_at(&mut self, offset: u64, len: usize) -> io::Result<Bytes> {
        let off = usize::try_from(offset).unwrap_or(self.0.len());
        if off >= self.0.len() || len == 0 {
            return Ok(Bytes::new());
        }
        let end = off.saturating_add(len).min(self.0.len());
        Ok(self.0.slice(off..end))
    }

    async fn size(&mut self) -> io::Result<u64> {
        Ok(self.0.len() as u64)
    }
}

/// Worker-owned permit bundle shared with every sender `spawn_blocking` slab reader (`P1-15`).
pub(crate) struct SendWorkerPermits {
    pub _buf: Arc<BufferPoolPermit>,
    pub _src_clone: OpenFilePermit,
    pub _ob_file: OpenFilePermit,
    pub _ob_space: Option<OutboardSpacePermit>,
}

/// Worker-owned permit bundle shared with every receiver `spawn_blocking` write/sync (`P1-15`).
pub(crate) struct RecvWorkerPermits {
    pub _buf: Arc<BufferPoolPermit>,
    pub open_file: Mutex<Option<OpenFilePermit>>,
}

/// Shared small-file (`<= 16 KiB`, `outboard_size == 0`) Bao encoder (`P1-07`).
/// Runs through `bao-tree 0.17`'s `encode_ranges_validated` with `EmptyOutboard` and does NOT
/// call `slab_writer.flush()` or `sink.finish()`.
pub(crate) async fn encode_small_file_bao_into_slab<S: TransferDataSink>(
    file_bytes: &[u8],
    root: [u8; 32],
    slab_writer: &mut SlabStreamWriter<'_, S>,
    cancel: &AtomicBool,
) -> Result<(), TransferError> {
    let total_bytes = file_bytes.len() as u64;
    let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
    let mut empty_ob = EmptyOutboard {
        tree,
        root: blake3::Hash::from(root),
    };
    let reader = BytesSliceReader(Bytes::copy_from_slice(file_bytes));
    map_encode_res(
        encode_ranges_validated(reader, &mut empty_ob, &ChunkRanges::all(), slab_writer).await,
        cancel,
    )
}

/// Wraps an `AsyncSliceReader` to report monotonic logical payload bytes read (excluding wire
/// headers and Bao parent hashes) for large individual files (`P2`).
struct ProgressSliceReader<R> {
    inner: R,
    progress: Option<(Arc<AtomicU64>, u64)>,
    max_end: u64,
}

impl<R: AsyncSliceReader> AsyncSliceReader for ProgressSliceReader<R> {
    async fn read_at(&mut self, offset: u64, len: usize) -> io::Result<Bytes> {
        let bytes = self.inner.read_at(offset, len).await?;
        if let Some((ref counter, base)) = self.progress {
            let end = offset.saturating_add(bytes.len() as u64);
            if end > self.max_end {
                self.max_end = end;
                counter.store(base.saturating_add(end), Ordering::Relaxed);
            }
        }
        Ok(bytes)
    }

    async fn size(&mut self) -> io::Result<u64> {
        self.inner.size().await
    }
}

/// Shared disk-outboard Bao encoder (`P1-07`) writing into a caller-owned `SlabStreamWriter`
/// without calling `flush()` or `sink.finish()`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn encode_large_file_bao_into_slab<S: TransferDataSink>(
    src_file: File,
    total_bytes: u64,
    outboard: DiskBackedOutboard,
    slab_writer: &mut SlabStreamWriter<'_, S>,
    cancel: Arc<AtomicBool>,
    src_clone_permit: OpenFilePermit,
    buf_permit: Arc<BufferPoolPermit>,
    io_tracker: Arc<BlockingIoTracker>,
    hooks: StreamIoFaultHooks,
    payload_progress: Option<(Arc<AtomicU64>, u64)>,
    ranges: ChunkRanges,
) -> Result<(), TransferError> {
    let (ob_root, ob_tree, ob_file, ob_bytes, ob_space, ob_file_permit) = outboard.into_parts();
    let permits = Arc::new(SendWorkerPermits {
        _buf: buf_permit,
        _src_clone: src_clone_permit,
        _ob_file: ob_file_permit,
        _ob_space: ob_space,
    });
    let src_reader = ProgressSliceReader {
        inner: SlabFileSliceReader::new(
            src_file,
            total_bytes,
            DEFAULT_SLAB_BYTES,
            cancel.clone(),
            permits.clone(),
            io_tracker.clone(),
            hooks.read_delay_ms,
        ),
        progress: payload_progress,
        max_end: 0,
    };
    let ob_reader = SlabFileSliceReader::new(
        ob_file,
        ob_bytes,
        OUTBOARD_SLAB_BYTES,
        cancel.clone(),
        permits,
        io_tracker,
        hooks.read_delay_ms,
    );
    let mut post_ob = PostOrderOutboard {
        root: blake3::Hash::from(ob_root),
        tree: ob_tree,
        data: ob_reader,
    };
    map_encode_res(
        encode_ranges_validated(src_reader, &mut post_ob, &ranges, slab_writer).await,
        &cancel,
    )
}

/// Shared per-file Bao verified decoder (`P1-07`) reusing a caller-owned `SlabStreamReader` and
/// `write_slab` (`256 KiB`). Does NOT call `verify_clean_eof()`, preserving any unread coalesced
/// bytes in `slab_reader` for the next file in a folder stream.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn decode_file_bao_from_slab<'a, S: TransferDataSource>(
    slab_reader: SlabStreamReader<'a, S>,
    write_slab: &mut Vec<u8>,
    expected_bao_root: [u8; 32],
    total_bytes: u64,
    staged_file: File,
    open_permit: OpenFilePermit,
    cancel: Arc<AtomicBool>,
    payload_progress: &AtomicU64,
    payload_base: u64,
    buf_permit: Arc<BufferPoolPermit>,
    io_tracker: Arc<BlockingIoTracker>,
    hooks: StreamIoFaultHooks,
) -> Result<
    (
        SlabStreamReader<'a, S>,
        File,
        OpenFilePermit,
        DurabilityLevel,
    ),
    TransferError,
> {
    let permits = Arc::new(RecvWorkerPermits {
        _buf: buf_permit,
        open_file: Mutex::new(Some(open_permit)),
    });
    let write_handle = Arc::new(Mutex::new(staged_file));
    let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
    let mut dec = ResponseDecoder::new(
        blake3::Hash::from(expected_bao_root),
        ChunkRanges::all(),
        tree,
        slab_reader,
    );
    write_slab.clear();
    let mut written = 0u64;

    let finished_reader = loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        match dec.next().await {
            ResponseDecoderNext::More((next_dec, item)) => {
                match item {
                    Ok(BaoContentItem::Parent(_)) => {}
                    Ok(BaoContentItem::Leaf(leaf)) => {
                        let chunk_len = leaf.data.len() as u64;
                        if leaf.offset != written || written.saturating_add(chunk_len) > total_bytes
                        {
                            return Err(TransferError::IntegrityMismatch(
                                "verified leaf offset/length mismatch".into(),
                            ));
                        }
                        if write_slab.len() + leaf.data.len() >= DEFAULT_SLAB_BYTES
                            && !write_slab.is_empty()
                        {
                            let taken = std::mem::take(write_slab);
                            *write_slab = flush_slab_blocking(
                                write_handle.clone(),
                                taken,
                                &io_tracker,
                                &permits,
                                hooks.write_delay_ms,
                            )
                            .await?;
                        }
                        write_slab.extend_from_slice(&leaf.data);
                        written += chunk_len;
                        payload_progress
                            .store(payload_base.saturating_add(written), Ordering::Relaxed);
                    }
                    Err(DecodeError::Io(e))
                        if e.kind() == io::ErrorKind::ConnectionAborted
                            || cancel.load(Ordering::Relaxed) =>
                    {
                        return Err(TransferError::Cancelled);
                    }
                    Err(DecodeError::ParentHashMismatch(n)) => {
                        return Err(TransferError::IntegrityMismatch(format!(
                            "Bao parent hash mismatch at {n:?}"
                        )));
                    }
                    Err(DecodeError::LeafHashMismatch(c)) => {
                        return Err(TransferError::IntegrityMismatch(format!(
                            "Bao leaf hash mismatch at {c:?}"
                        )));
                    }
                    Err(DecodeError::Io(e)) => {
                        return Err(TransferError::IntegrityMismatch(format!(
                            "Bao stream truncated/IO: {e}"
                        )));
                    }
                    Err(DecodeError::ParentNotFound(n)) => {
                        return Err(TransferError::IntegrityMismatch(format!(
                            "Bao stream missing parent {n:?}"
                        )));
                    }
                    Err(DecodeError::LeafNotFound(c)) => {
                        return Err(TransferError::IntegrityMismatch(format!(
                            "Bao stream missing leaf {c:?}"
                        )));
                    }
                }
                dec = next_dec;
            }
            ResponseDecoderNext::Done(reader) => break reader,
        }
    };

    if written != total_bytes {
        return Err(TransferError::IntegrityMismatch(format!(
            "verified byte count mismatch ({written} != {total_bytes})"
        )));
    }
    if !write_slab.is_empty() {
        let taken = std::mem::take(write_slab);
        *write_slab = flush_slab_blocking(
            write_handle.clone(),
            taken,
            &io_tracker,
            &permits,
            hooks.write_delay_ms,
        )
        .await?;
    }

    let sync_token = io_tracker.begin();
    let sync_permits = permits.clone();
    let sync_delay_ms = hooks.sync_delay_ms;
    let (synced_file, file_dur) =
        tokio::task::spawn_blocking(move || -> Result<(File, DurabilityLevel), TransferError> {
            let (_token, _permits) = (sync_token, sync_permits);
            if sync_delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(sync_delay_ms));
            }
            let file = Arc::into_inner(write_handle)
                .ok_or_else(|| TransferError::Io("staged file handle still shared at sync".into()))?
                .into_inner()
                .map_err(|_| TransferError::Io("staged file mutex poisoned".into()))?;
            let dur = sync_file_durable_level(&file)?;
            Ok((file, dur))
        })
        .await
        .map_err(|e| TransferError::Io(format!("blocking sync task failed: {e}")))??;

    let open_permit = permits
        .open_file
        .lock()
        .map_err(|_| TransferError::Io("receiver permit mutex poisoned".into()))?
        .take()
        .ok_or_else(|| TransferError::Io("receiver open file permit already taken".into()))?;
    Ok((finished_reader, synced_file, open_permit, file_dur))
}

async fn flush_slab_blocking(
    handle: Arc<Mutex<File>>,
    mut slab: Vec<u8>,
    tracker: &Arc<BlockingIoTracker>,
    permits: &Arc<RecvWorkerPermits>,
    delay_ms: u64,
) -> Result<Vec<u8>, TransferError> {
    let token = tracker.begin();
    let permits = permits.clone();
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, TransferError> {
        let (_token, _permits) = (token, permits);
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        let mut guard = handle
            .lock()
            .map_err(|_| TransferError::Io("staged file mutex poisoned".into()))?;
        guard
            .write_all(&slab)
            .map_err(|e| TransferError::Io(format!("write staged payload failed: {e}")))?;
        slab.clear();
        Ok(slab)
    })
    .await
    .map_err(|e| TransferError::Io(format!("blocking write task failed: {e}")))?
}

fn map_encode_res(res: Result<(), EncodeError>, cancel: &AtomicBool) -> Result<(), TransferError> {
    match res {
        Ok(()) => Ok(()),
        Err(EncodeError::Io(e))
            if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) =>
        {
            Err(TransferError::Cancelled)
        }
        Err(EncodeError::ParentHashMismatch(n)) => Err(TransferError::SourceMutated(format!(
            "source parent hash mismatch at {n:?}"
        ))),
        Err(EncodeError::LeafHashMismatch(c)) => Err(TransferError::SourceMutated(format!(
            "source content mutated in place at {c:?}"
        ))),
        Err(EncodeError::SizeMismatch) => Err(TransferError::SourceMutated(
            "source size changed during streaming".into(),
        )),
        Err(EncodeError::Io(e)) => Err(TransferError::Io(format!("verified send I/O error: {e}"))),
        Err(EncodeError::ParentWrite(n)) => Err(TransferError::Io(format!(
            "send parent write failure at {n:?}"
        ))),
        Err(EncodeError::LeafWrite(c)) => Err(TransferError::Io(format!(
            "send leaf write failure at {c:?}"
        ))),
    }
}
