use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bao_tree::io::fsm::{ResponseDecoder, ResponseDecoderNext, encode_ranges_validated};
use bao_tree::io::outboard::PostOrderOutboard;
use bao_tree::io::sync::outboard_post_order;
use bao_tree::io::{BaoContentItem, DecodeError, EncodeError};
use bao_tree::{BaoTree, ChunkRanges};

use crate::bao_slab::{
    OUTBOARD_SLAB_BYTES, RECEIVER_STREAM_BUFFER_BYTES, SENDER_PREP_BUFFER_BYTES,
    SENDER_STREAM_BUFFER_BYTES, SlabFileSliceReader, SlabStreamReader, SlabStreamWriter,
};
use crate::platform::sync_file_durable;
use crate::{
    BAO_BLOCK_SIZE, BufferPoolPermit, HashWorkerPermit, OpenFilePermit, OutboardSpacePermit,
    PinnedSourceFile, TransferDataSink, TransferDataSource, TransferError, expected_outboard_bytes,
};

pub use crate::bao_slab::DEFAULT_SLAB_BYTES;

/// Disk-backed anonymous post-order `bao-tree 0.17` outboard (`INV-PERF-01`/`02`, `P1-13`).
/// Owns both its `OutboardSpacePermit` AND its `OpenFilePermit` until dropped.
pub struct DiskBackedOutboard {
    root: [u8; 32],
    tree: BaoTree,
    outboard_file: File,
    outboard_bytes: u64,
    _outboard_space_permit: Option<OutboardSpacePermit>,
    _outboard_file_permit: OpenFilePermit,
}

impl DiskBackedOutboard {
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn outboard_bytes(&self) -> u64 {
        self.outboard_bytes
    }

    /// Build a disk-backed post-order Bao outboard sequentially from a pre-pinned `PinnedSourceFile`.
    /// Enforces exact application-owned permit accounting (`P1-13`):
    /// - `prep_buf_permit` >= `SENDER_PREP_BUFFER_BYTES` (512 KiB)
    /// - `_src_clone_permit` accounts for the cloned source FD during preparation
    /// - `outboard_file_permit` accounts for the anonymous outboard FD until streaming finishes
    /// - `_hash_permit` bounds concurrent hashing workers
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        pinned: &PinnedSourceFile,
        source_path: &Path,
        cancel: &AtomicBool,
        hashed_bytes: &AtomicU64,
        outboard_space_permit: Option<OutboardSpacePermit>,
        outboard_file_permit: OpenFilePermit,
        _src_clone_permit: OpenFilePermit,
        prep_buf_permit: BufferPoolPermit,
        _hash_permit: HashWorkerPermit,
    ) -> Result<Self, TransferError> {
        if prep_buf_permit.bytes() < SENDER_PREP_BUFFER_BYTES {
            return Err(TransferError::BudgetExceeded(format!("prep buffer permit {} < {SENDER_PREP_BUFFER_BYTES}", prep_buf_permit.bytes())));
        }
        pinned.verify_unchanged(source_path)?;
        let total_bytes = pinned.total_bytes();
        let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
        let expected_ob_bytes = expected_outboard_bytes(total_bytes);

        let mut src_clone = pinned.file().try_clone().map_err(|e| TransferError::Io(format!("clone pinned source failed: {e}")))?;
        src_clone.seek(SeekFrom::Start(0)).map_err(|e| TransferError::Io(format!("seek pinned source failed: {e}")))?;

        let ob_file = tempfile::tempfile().map_err(|e| TransferError::Io(format!("create anonymous outboard temp failed: {e}")))?;
        let mut ob_writer = BufWriter::with_capacity(DEFAULT_SLAB_BYTES, ob_file);
        let mut reader = CancelProgressReader { inner: BufReader::with_capacity(DEFAULT_SLAB_BYTES, src_clone), cancel, hashed_bytes, total_read: 0 };

        let root_hash = match outboard_post_order(&mut reader, tree, &mut ob_writer) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) => return Err(TransferError::Cancelled),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(TransferError::SourceMutated("source truncated during prep".into())),
            Err(e) => return Err(TransferError::Io(format!("outboard preparation failed: {e}"))),
        };
        if reader.total_read != total_bytes {
            return Err(TransferError::SourceMutated(format!("source read length mismatch ({} != {total_bytes})", reader.total_read)));
        }
        let outboard_file = ob_writer.into_inner().map_err(|e| TransferError::Io(format!("flush outboard temp failed: {}", e.error())))?;
        let actual_ob_bytes = outboard_file.metadata().map_err(|e| TransferError::Io(format!("stat outboard temp failed: {e}")))?.len();
        if actual_ob_bytes != expected_ob_bytes {
            return Err(TransferError::Io(format!("unexpected outboard size ({actual_ob_bytes} != {expected_ob_bytes})")));
        }
        pinned.verify_unchanged(source_path)?;
        Ok(Self {
            root: *root_hash.as_bytes(),
            tree,
            outboard_file,
            outboard_bytes: actual_ob_bytes,
            _outboard_space_permit: outboard_space_permit,
            _outboard_file_permit: outboard_file_permit,
        })
    }
}

/// Stream a `PinnedSourceFile` validated block-by-block against its `DiskBackedOutboard` over a
/// transport-independent `TransferDataSink`. Enforces `buf_permit >= SENDER_STREAM_BUFFER_BYTES`
/// (576 KiB) and `_src_clone_permit` (`P1-13`); offloads slab disk reads to `spawn_blocking`.
#[allow(clippy::too_many_arguments)]
pub async fn stream_send_verified<S: TransferDataSink>(
    pinned: &PinnedSourceFile,
    source_path: &Path,
    outboard: DiskBackedOutboard,
    sink: &mut S,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
    _src_clone_permit: OpenFilePermit,
    buf_permit: BufferPoolPermit,
) -> Result<(), TransferError> {
    if buf_permit.bytes() < SENDER_STREAM_BUFFER_BYTES {
        return Err(TransferError::BudgetExceeded(format!(
            "sender stream buffer permit {} < required {SENDER_STREAM_BUFFER_BYTES}",
            buf_permit.bytes()
        )));
    }
    pinned.verify_unchanged(source_path)?;

    let src_file = pinned
        .file()
        .try_clone()
        .map_err(|e| TransferError::Io(format!("clone pinned source for streaming failed: {e}")))?;
    let src_reader = SlabFileSliceReader::new(src_file, pinned.total_bytes(), DEFAULT_SLAB_BYTES, cancel.clone());
    let ob_reader = SlabFileSliceReader::new(
        outboard.outboard_file,
        outboard.outboard_bytes,
        OUTBOARD_SLAB_BYTES,
        cancel.clone(),
    );
    let mut post_ob = PostOrderOutboard {
        root: blake3::Hash::from(outboard.root),
        tree: outboard.tree,
        data: ob_reader,
    };
    let mut slab_writer = SlabStreamWriter::new(sink, DEFAULT_SLAB_BYTES, cancel.clone(), bytes_sent);

    let encode_res = encode_ranges_validated(
        src_reader,
        &mut post_ob,
        &ChunkRanges::all(),
        &mut slab_writer,
    )
    .await;

    match encode_res {
        Ok(()) => {}
        Err(EncodeError::Io(e)) if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) => {
            return Err(TransferError::Cancelled);
        }
        Err(EncodeError::ParentHashMismatch(n)) => {
            return Err(TransferError::SourceMutated(format!("source parent hash mismatch at {n:?}")));
        }
        Err(EncodeError::LeafHashMismatch(c)) => {
            return Err(TransferError::SourceMutated(format!("source content mutated in place at {c:?}")));
        }
        Err(EncodeError::SizeMismatch) => {
            return Err(TransferError::SourceMutated("source size changed during streaming".into()));
        }
        Err(EncodeError::Io(e)) => return Err(TransferError::Io(format!("verified send I/O error: {e}"))),
        Err(EncodeError::ParentWrite(n)) => return Err(TransferError::Io(format!("send parent write failure at {n:?}"))),
        Err(EncodeError::LeafWrite(c)) => return Err(TransferError::Io(format!("send leaf write failure at {c:?}"))),
    }

    slab_writer.flush().await?;
    pinned.verify_unchanged(source_path)?;
    sink.finish()?;
    Ok(())
}

/// Receive and cryptographically verify a `bao-tree 0.17` stream block-by-block. Enforces
/// `buf_permit >= RECEIVER_STREAM_BUFFER_BYTES` (512 KiB, `P1-13`) and offloads `256 KiB` file
/// slab writes + final `sync_file_durable` to `spawn_blocking` so slow disk I/O never stalls async workers.
/// Consumes `staged_file` (closing it automatically on error) and returns it synced on success.
#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_verified<S: TransferDataSource>(
    source: &mut S,
    expected_bao_root: [u8; 32],
    total_bytes: u64,
    staged_file: File,
    cancel: Arc<AtomicBool>,
    bytes_received: Arc<AtomicU64>,
    buf_permit: BufferPoolPermit,
) -> Result<File, TransferError> {
    if buf_permit.bytes() < RECEIVER_STREAM_BUFFER_BYTES {
        return Err(TransferError::BudgetExceeded(format!(
            "receiver stream buffer permit {} < required {RECEIVER_STREAM_BUFFER_BYTES}",
            buf_permit.bytes()
        )));
    }
    let write_handle = Arc::new(Mutex::new(staged_file));
    let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
    let slab_reader = SlabStreamReader::new(source, DEFAULT_SLAB_BYTES, cancel.clone());
    let mut dec = ResponseDecoder::new(
        blake3::Hash::from(expected_bao_root),
        ChunkRanges::all(),
        tree,
        slab_reader,
    );
    let mut write_slab = Vec::with_capacity(DEFAULT_SLAB_BYTES);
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
                        if leaf.offset != written || written.saturating_add(chunk_len) > total_bytes {
                            return Err(TransferError::IntegrityMismatch("verified leaf offset/length mismatch".into()));
                        }
                        if write_slab.len() + leaf.data.len() >= DEFAULT_SLAB_BYTES && !write_slab.is_empty() {
                            write_slab = flush_slab_blocking(write_handle.clone(), write_slab).await?;
                        }
                        write_slab.extend_from_slice(&leaf.data);
                        written += chunk_len;
                        bytes_received.store(written, Ordering::Relaxed);
                    }
                    Err(DecodeError::Io(e))
                        if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) =>
                    {
                        return Err(TransferError::Cancelled);
                    }
                    Err(DecodeError::ParentHashMismatch(n)) => return Err(TransferError::IntegrityMismatch(format!("Bao parent hash mismatch at {n:?}"))),
                    Err(DecodeError::LeafHashMismatch(c)) => return Err(TransferError::IntegrityMismatch(format!("Bao leaf hash mismatch at {c:?}"))),
                    Err(DecodeError::Io(e)) => return Err(TransferError::IntegrityMismatch(format!("Bao stream truncated/IO: {e}"))),
                    Err(DecodeError::ParentNotFound(n)) => return Err(TransferError::IntegrityMismatch(format!("Bao stream missing parent {n:?}"))),
                    Err(DecodeError::LeafNotFound(c)) => return Err(TransferError::IntegrityMismatch(format!("Bao stream missing leaf {c:?}"))),
                }
                dec = next_dec;
            }
            ResponseDecoderNext::Done(reader) => break reader,
        }
    };

    if written != total_bytes {
        return Err(TransferError::IntegrityMismatch(format!("verified byte count mismatch ({written} != {total_bytes})")));
    }
    finished_reader.verify_clean_eof().await?;
    if !write_slab.is_empty() {
        let _ = flush_slab_blocking(write_handle.clone(), write_slab).await?;
    }
    let synced_file = tokio::task::spawn_blocking(move || -> Result<File, TransferError> {
        let file = Arc::into_inner(write_handle)
            .ok_or_else(|| TransferError::Io("staged file handle still shared at sync".into()))?
            .into_inner()
            .map_err(|_| TransferError::Io("staged file mutex poisoned".into()))?;
        sync_file_durable(&file)?;
        Ok(file)
    })
    .await
    .map_err(|e| TransferError::Io(format!("blocking sync task failed: {e}")))??;
    Ok(synced_file)
}

async fn flush_slab_blocking(handle: Arc<Mutex<File>>, mut slab: Vec<u8>) -> Result<Vec<u8>, TransferError> {
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, TransferError> {
        let mut guard = handle.lock().map_err(|_| TransferError::Io("staged file mutex poisoned".into()))?;
        guard.write_all(&slab).map_err(|e| TransferError::Io(format!("write staged payload failed: {e}")))?;
        slab.clear();
        Ok(slab)
    })
    .await
    .map_err(|e| TransferError::Io(format!("blocking write task failed: {e}")))?
}

struct CancelProgressReader<'a, R: Read> {
    inner: R,
    cancel: &'a AtomicBool,
    hashed_bytes: &'a AtomicU64,
    total_read: u64,
}

impl<R: Read> Read for CancelProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "transfer cancelled"));
        }
        let n = self.inner.read(buf)?;
        self.total_read = self.total_read.saturating_add(n as u64);
        self.hashed_bytes.store(self.total_read, Ordering::Relaxed);
        Ok(n)
    }
}
