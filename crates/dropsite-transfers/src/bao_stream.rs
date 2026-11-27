use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bao_tree::io::{BaoContentItem, DecodeError, EncodeError};
use bao_tree::io::fsm::{ResponseDecoder, ResponseDecoderNext, encode_ranges_validated};
use bao_tree::io::outboard::PostOrderOutboard;
use bao_tree::io::sync::outboard_post_order;
use bao_tree::{BaoTree, ChunkRanges};

use crate::bao_slab::{OUTBOARD_SLAB_BYTES, SlabFileSliceReader, SlabStreamReader, SlabStreamWriter};
use crate::platform::sync_file_durable;
use crate::{
    BAO_BLOCK_SIZE, BufferPoolPermit, HashWorkerPermit, OutboardSpacePermit, PinnedSourceFile,
    TransferDataSink, TransferDataSource, TransferError, expected_outboard_bytes,
};

pub use crate::bao_slab::DEFAULT_SLAB_BYTES;

/// Disk-backed anonymous post-order `bao-tree 0.17` outboard (`INV-PERF-01`/`02`).
/// Stores Merkle parent hashes in an anonymous `tempfile::tempfile()` so sender RAM stays $O(1)$
/// even for 100 GiB+ files, and OS reclaims disk space automatically on drop or crash.
pub struct DiskBackedOutboard {
    root: [u8; 32],
    tree: BaoTree,
    outboard_file: File,
    outboard_bytes: u64,
    _outboard_permit: Option<OutboardSpacePermit>,
}

impl DiskBackedOutboard {
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn outboard_bytes(&self) -> u64 {
        self.outboard_bytes
    }

    /// Build a disk-backed post-order Bao outboard sequentially from a pre-pinned `PinnedSourceFile`.
    /// Owns `_hash_permit` strictly for the duration of the blocking pass; retains `outboard_permit`
    /// inside the returned `DiskBackedOutboard` until streaming completes or aborts.
    pub fn build(
        pinned: &PinnedSourceFile,
        source_path: &Path,
        cancel: &AtomicBool,
        hashed_bytes: &AtomicU64,
        outboard_permit: Option<OutboardSpacePermit>,
        _hash_permit: HashWorkerPermit,
    ) -> Result<Self, TransferError> {
        pinned.verify_unchanged(source_path)?;
        let total_bytes = pinned.total_bytes();
        let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
        let expected_ob_bytes = expected_outboard_bytes(total_bytes);

        let mut src_clone = pinned
            .file()
            .try_clone()
            .map_err(|e| TransferError::Io(format!("clone pinned source handle failed: {e}")))?;
        src_clone
            .seek(SeekFrom::Start(0))
            .map_err(|e| TransferError::Io(format!("seek pinned source failed: {e}")))?;

        let ob_file = tempfile::tempfile()
            .map_err(|e| TransferError::Io(format!("create anonymous outboard temp file failed: {e}")))?;
        let mut ob_writer = BufWriter::with_capacity(DEFAULT_SLAB_BYTES, ob_file);
        let mut reader = CancelProgressReader {
            inner: BufReader::with_capacity(DEFAULT_SLAB_BYTES, src_clone),
            cancel,
            hashed_bytes,
            total_read: 0,
        };

        let root_hash = match outboard_post_order(&mut reader, tree, &mut ob_writer) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) => {
                return Err(TransferError::Cancelled);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(TransferError::SourceMutated(
                    "source file truncated during outboard preparation".into(),
                ));
            }
            Err(e) => return Err(TransferError::Io(format!("outboard preparation failed: {e}"))),
        };

        if reader.total_read != total_bytes {
            return Err(TransferError::SourceMutated(format!(
                "source read length mismatch during preparation ({} != {total_bytes})",
                reader.total_read
            )));
        }

        let outboard_file = ob_writer
            .into_inner()
            .map_err(|e| TransferError::Io(format!("flush outboard temp file failed: {}", e.error())))?;
        let actual_ob_bytes = outboard_file
            .metadata()
            .map_err(|e| TransferError::Io(format!("stat outboard temp file failed: {e}")))?
            .len();
        if actual_ob_bytes != expected_ob_bytes {
            return Err(TransferError::Io(format!("unexpected outboard size ({actual_ob_bytes} != {expected_ob_bytes})")));
        }

        // Re-verify pinned handle & path identity AFTER Pass 1 (catches mtime/len/inode swap mid-hash).
        pinned.verify_unchanged(source_path)?;

        Ok(Self { root: *root_hash.as_bytes(), tree, outboard_file, outboard_bytes: actual_ob_bytes, _outboard_permit: outboard_permit })
    }
}

/// Stream a `PinnedSourceFile` validated block-by-block against its disk-backed `DiskBackedOutboard`
/// over a transport-independent `TransferDataSink` using bounded `256 KiB` read/write slabs.
pub async fn stream_send_verified<S: TransferDataSink>(
    pinned: &PinnedSourceFile,
    source_path: &Path,
    outboard: DiskBackedOutboard,
    sink: &mut S,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
    _buf_permit: BufferPoolPermit,
) -> Result<(), TransferError> {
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
            return Err(TransferError::SourceMutated(format!(
                "source parent hash mismatch during streaming at node {n:?}"
            )));
        }
        Err(EncodeError::LeafHashMismatch(c)) => {
            return Err(TransferError::SourceMutated(format!(
                "source content mutated in place during streaming at chunk {c:?}"
            )));
        }
        Err(EncodeError::SizeMismatch) => {
            return Err(TransferError::SourceMutated(
                "source size changed during streaming".into(),
            ));
        }
        Err(EncodeError::Io(e)) => {
            return Err(TransferError::Io(format!("verified send I/O error: {e}")));
        }
        Err(EncodeError::ParentWrite(n)) => {
            return Err(TransferError::Io(format!("verified send parent write failure at {n:?}")));
        }
        Err(EncodeError::LeafWrite(c)) => {
            return Err(TransferError::Io(format!("verified send leaf write failure at {c:?}")));
        }
    }

    slab_writer.flush().await?;
    // Pre-FIN source integrity re-check (catches mutations to already-sent regions before FIN).
    pinned.verify_unchanged(source_path)?;
    sink.finish()?;
    Ok(())
}

/// Receive and cryptographically verify a `bao-tree 0.17` stream block-by-block against
/// `expected_bao_root` and `total_bytes`, writing verified leaves to the confined exclusive
/// `staged_file`, asserting exact length + clean EOF (zero trailing bytes), and syncing to disk.
#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_verified<S: TransferDataSource>(
    source: &mut S,
    expected_bao_root: [u8; 32],
    total_bytes: u64,
    staged_file: &mut File,
    cancel: Arc<AtomicBool>,
    bytes_received: Arc<AtomicU64>,
    _buf_permit: BufferPoolPermit,
) -> Result<(), TransferError> {
    let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
    let slab_reader = SlabStreamReader::new(source, DEFAULT_SLAB_BYTES, cancel.clone());
    let mut dec = ResponseDecoder::new(
        blake3::Hash::from(expected_bao_root),
        ChunkRanges::all(),
        tree,
        slab_reader,
    );
    let mut writer = BufWriter::with_capacity(DEFAULT_SLAB_BYTES, &mut *staged_file);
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
                            return Err(TransferError::IntegrityMismatch(
                                "verified leaf offset or total length mismatch".into(),
                            ));
                        }
                        writer.write_all(&leaf.data).map_err(|e| {
                            TransferError::Io(format!("write staged payload failed: {e}"))
                        })?;
                        written += chunk_len;
                        bytes_received.store(written, Ordering::Relaxed);
                    }
                    Err(DecodeError::Io(e))
                        if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) =>
                    {
                        return Err(TransferError::Cancelled);
                    }
                    Err(DecodeError::ParentHashMismatch(n)) => {
                        return Err(TransferError::IntegrityMismatch(format!("Bao parent hash mismatch at {n:?}")));
                    }
                    Err(DecodeError::LeafHashMismatch(c)) => {
                        return Err(TransferError::IntegrityMismatch(format!("Bao leaf hash mismatch at {c:?}")));
                    }
                    Err(DecodeError::Io(e)) => {
                        return Err(TransferError::IntegrityMismatch(format!("Bao stream truncated/IO: {e}")));
                    }
                    Err(DecodeError::ParentNotFound(n)) => {
                        return Err(TransferError::IntegrityMismatch(format!("Bao stream missing parent {n:?}")));
                    }
                    Err(DecodeError::LeafNotFound(c)) => {
                        return Err(TransferError::IntegrityMismatch(format!("Bao stream missing leaf {c:?}")));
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
    finished_reader.verify_clean_eof().await?;
    writer
        .flush()
        .map_err(|e| TransferError::Io(format!("flush staged payload failed: {e}")))?;
    drop(writer);
    sync_file_durable(staged_file)?;
    Ok(())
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
