use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bao_tree::io::sync::outboard_post_order;
use bao_tree::{BaoTree, ChunkNum, ChunkRanges};
use dropsite_protocol::file_resume::{
    FileResumeCommitment, MissingFileRange, validate_file_resume_ranges,
};

use crate::bao_slab::{
    BlockingIoTracker, RECEIVER_STREAM_BUFFER_BYTES, SENDER_PREP_BUFFER_BYTES,
    SENDER_STREAM_BUFFER_BYTES, SlabStreamReader, SlabStreamWriter, StreamIoFaultHooks,
};
use crate::bao_stream_shared::{decode_file_bao_from_slab, encode_large_file_bao_into_slab};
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
    outboard_space_permit: Option<OutboardSpacePermit>,
    outboard_file_permit: OpenFilePermit,
}

impl DiskBackedOutboard {
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn outboard_bytes(&self) -> u64 {
        self.outboard_bytes
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        [u8; 32],
        BaoTree,
        File,
        u64,
        Option<OutboardSpacePermit>,
        OpenFilePermit,
    ) {
        (
            self.root,
            self.tree,
            self.outboard_file,
            self.outboard_bytes,
            self.outboard_space_permit,
            self.outboard_file_permit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build(
        pinned: &PinnedSourceFile,
        source_path: &Path,
        cancel: &AtomicBool,
        hashed_bytes: &AtomicU64,
        outboard_space_permit: Option<OutboardSpacePermit>,
        outboard_file_permit: OpenFilePermit,
        src_clone_permit: OpenFilePermit,
        prep_buf_permit: BufferPoolPermit,
        hash_permit: HashWorkerPermit,
    ) -> Result<Self, TransferError> {
        pinned.verify_unchanged(source_path)?;
        let ob = Self::build_from_open_file(
            pinned.file(),
            pinned.total_bytes(),
            cancel,
            hashed_bytes,
            outboard_space_permit,
            outboard_file_permit,
            src_clone_permit,
            prep_buf_permit,
            hash_permit,
        )?;
        pinned.verify_unchanged(source_path)?;
        Ok(ob)
    }

    /// Build a disk-backed post-order outboard from an already-verified open regular file handle
    /// (shared by single-file M1.2 and folder M1.3 senders).
    #[allow(clippy::too_many_arguments)]
    pub fn build_from_open_file(
        file: &File,
        total_bytes: u64,
        cancel: &AtomicBool,
        hashed_bytes: &AtomicU64,
        outboard_space_permit: Option<OutboardSpacePermit>,
        outboard_file_permit: OpenFilePermit,
        _src_clone_permit: OpenFilePermit,
        prep_buf_permit: BufferPoolPermit,
        _hash_permit: HashWorkerPermit,
    ) -> Result<Self, TransferError> {
        if prep_buf_permit.bytes() < SENDER_PREP_BUFFER_BYTES {
            return Err(TransferError::BudgetExceeded(format!(
                "prep buffer permit {} < {SENDER_PREP_BUFFER_BYTES}",
                prep_buf_permit.bytes()
            )));
        }
        let tree = BaoTree::new(total_bytes, BAO_BLOCK_SIZE);
        let expected_ob_bytes = expected_outboard_bytes(total_bytes);

        let mut src_clone = file
            .try_clone()
            .map_err(|e| TransferError::Io(format!("clone source handle failed: {e}")))?;
        src_clone
            .seek(SeekFrom::Start(0))
            .map_err(|e| TransferError::Io(format!("seek source handle failed: {e}")))?;
        let ob_file = tempfile::tempfile().map_err(|e| {
            TransferError::Io(format!("create anonymous outboard temp failed: {e}"))
        })?;
        let mut ob_writer = BufWriter::with_capacity(DEFAULT_SLAB_BYTES, ob_file);
        let mut reader = CancelProgressReader {
            inner: BufReader::with_capacity(DEFAULT_SLAB_BYTES, src_clone),
            cancel,
            hashed_bytes,
            total_read: 0,
        };

        let root_hash = match outboard_post_order(&mut reader, tree, &mut ob_writer) {
            Ok(h) => h,
            Err(e)
                if e.kind() == io::ErrorKind::ConnectionAborted
                    || cancel.load(Ordering::Relaxed) =>
            {
                return Err(TransferError::Cancelled);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(TransferError::SourceMutated(
                    "source truncated during prep".into(),
                ));
            }
            Err(e) => {
                return Err(TransferError::Io(format!(
                    "outboard preparation failed: {e}"
                )));
            }
        };
        if reader.total_read != total_bytes {
            return Err(TransferError::SourceMutated(format!(
                "source read length mismatch ({} != {total_bytes})",
                reader.total_read
            )));
        }
        let outboard_file = ob_writer
            .into_inner()
            .map_err(|e| TransferError::Io(format!("flush outboard temp failed: {}", e.error())))?;
        let actual_ob_bytes = outboard_file
            .metadata()
            .map_err(|e| TransferError::Io(format!("stat outboard temp failed: {e}")))?
            .len();
        if actual_ob_bytes != expected_ob_bytes {
            return Err(TransferError::Io(format!(
                "unexpected outboard size ({actual_ob_bytes} != {expected_ob_bytes})"
            )));
        }
        Ok(Self {
            root: *root_hash.as_bytes(),
            tree,
            outboard_file,
            outboard_bytes: actual_ob_bytes,
            outboard_space_permit,
            outboard_file_permit,
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn stream_send_verified<S: TransferDataSink>(
    pinned: &PinnedSourceFile,
    source_path: &Path,
    outboard: DiskBackedOutboard,
    sink: &mut S,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
    src_clone_permit: OpenFilePermit,
    buf_permit: BufferPoolPermit,
) -> Result<(), TransferError> {
    stream_send_verified_with_hooks(
        pinned,
        source_path,
        outboard,
        sink,
        cancel,
        bytes_sent,
        src_clone_permit,
        buf_permit,
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
}

/// M1.2 single-file verified sender built directly on shared `encode_large_file_bao_into_slab`.
#[allow(clippy::too_many_arguments)]
pub async fn stream_send_verified_with_hooks<S: TransferDataSink>(
    pinned: &PinnedSourceFile,
    source_path: &Path,
    outboard: DiskBackedOutboard,
    sink: &mut S,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
    src_clone_permit: OpenFilePermit,
    buf_permit: BufferPoolPermit,
    io_tracker: Arc<BlockingIoTracker>,
    hooks: StreamIoFaultHooks,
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
    let mut slab_writer =
        SlabStreamWriter::new(sink, DEFAULT_SLAB_BYTES, cancel.clone(), bytes_sent);
    encode_large_file_bao_into_slab(
        src_file,
        pinned.total_bytes(),
        outboard,
        &mut slab_writer,
        cancel,
        src_clone_permit,
        Arc::new(buf_permit),
        io_tracker,
        hooks,
        None,
        ChunkRanges::all(),
    )
    .await?;
    slab_writer.flush().await?;
    pinned.verify_unchanged(source_path)?;
    sink.finish()?;
    Ok(())
}

/// Rebuild the sender's Bao outboard for the original source before calling this
/// function. A changed root or size invalidates the retry; the durable ID is not
/// an authorization credential.
#[allow(clippy::too_many_arguments)]
pub async fn stream_send_resume_verified<S: TransferDataSink>(
    pinned: &PinnedSourceFile,
    source_path: &Path,
    outboard: DiskBackedOutboard,
    commitment: &FileResumeCommitment,
    ranges: &[MissingFileRange],
    sink: &mut S,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
    src_clone_permit: OpenFilePermit,
    buf_permit: BufferPoolPermit,
    io_tracker: Arc<BlockingIoTracker>,
) -> Result<(), TransferError> {
    if pinned.total_bytes() != commitment.total_bytes || outboard.root() != commitment.bao_root {
        return Err(TransferError::SourceMutated(
            "resume source no longer matches original commitment".into(),
        ));
    }
    pinned.verify_unchanged(source_path)?;
    let src_file = pinned
        .file()
        .try_clone()
        .map_err(|e| TransferError::Io(format!("clone pinned resume source failed: {e}")))?;
    stream_bao_ranges(
        src_file,
        commitment.total_bytes,
        outboard,
        ranges,
        sink,
        cancel,
        bytes_sent,
        src_clone_permit,
        buf_permit,
        io_tracker,
    )
    .await?;
    pinned.verify_unchanged(source_path)?;
    sink.finish()?;
    Ok(())
}

/// Stream one bounded Bao response. The caller defines framing and verifies its
/// own source identity before and after using the pinned handle.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_bao_ranges<S: TransferDataSink>(
    src_file: File,
    total: u64,
    outboard: DiskBackedOutboard,
    ranges: &[MissingFileRange],
    sink: &mut S,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
    src_permit: OpenFilePermit,
    buf_permit: BufferPoolPermit,
    io_tracker: Arc<BlockingIoTracker>,
) -> Result<(), TransferError> {
    validate_file_resume_ranges(total, ranges)?;
    if buf_permit.bytes() < SENDER_STREAM_BUFFER_BYTES {
        return Err(TransferError::BudgetExceeded(
            "sender resume buffer permit too small".into(),
        ));
    }
    let mut requested = ChunkRanges::empty();
    for range in ranges {
        requested.union_with(&ChunkRanges::from(
            ChunkNum::full_chunks(range.start)..ChunkNum::chunks(range.end),
        ));
    }
    let mut writer = SlabStreamWriter::new(sink, DEFAULT_SLAB_BYTES, cancel.clone(), bytes_sent);
    encode_large_file_bao_into_slab(
        src_file,
        total,
        outboard,
        &mut writer,
        cancel,
        src_permit,
        Arc::new(buf_permit),
        io_tracker,
        StreamIoFaultHooks::default(),
        None,
        requested,
    )
    .await?;
    writer.flush().await
}

#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_verified<S: TransferDataSource>(
    source: &mut S,
    expected_bao_root: [u8; 32],
    total_bytes: u64,
    staged_file: File,
    open_permit: OpenFilePermit,
    cancel: Arc<AtomicBool>,
    bytes_received: Arc<AtomicU64>,
    buf_permit: BufferPoolPermit,
) -> Result<(File, OpenFilePermit), TransferError> {
    stream_recv_verified_with_hooks(
        source,
        expected_bao_root,
        total_bytes,
        staged_file,
        open_permit,
        cancel,
        bytes_received,
        buf_permit,
        BlockingIoTracker::new(),
        StreamIoFaultHooks::default(),
    )
    .await
}

/// M1.2 single-file verified receiver built directly on shared `decode_file_bao_from_slab`.
#[allow(clippy::too_many_arguments)]
pub async fn stream_recv_verified_with_hooks<S: TransferDataSource>(
    source: &mut S,
    expected_bao_root: [u8; 32],
    total_bytes: u64,
    staged_file: File,
    open_permit: OpenFilePermit,
    cancel: Arc<AtomicBool>,
    bytes_received: Arc<AtomicU64>,
    buf_permit: BufferPoolPermit,
    io_tracker: Arc<BlockingIoTracker>,
    hooks: StreamIoFaultHooks,
) -> Result<(File, OpenFilePermit), TransferError> {
    if buf_permit.bytes() < RECEIVER_STREAM_BUFFER_BYTES {
        return Err(TransferError::BudgetExceeded(format!(
            "receiver stream buffer permit {} < required {RECEIVER_STREAM_BUFFER_BYTES}",
            buf_permit.bytes()
        )));
    }
    let slab_reader = SlabStreamReader::new(source, DEFAULT_SLAB_BYTES, cancel.clone());
    let mut write_slab = Vec::with_capacity(DEFAULT_SLAB_BYTES);
    let (finished_reader, synced_file, open_permit, _dur) = decode_file_bao_from_slab(
        slab_reader,
        &mut write_slab,
        expected_bao_root,
        total_bytes,
        staged_file,
        open_permit,
        cancel,
        &bytes_received,
        0,
        Arc::new(buf_permit),
        io_tracker,
        hooks,
    )
    .await?;
    finished_reader.verify_clean_eof().await?;
    Ok((synced_file, open_permit))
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
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "transfer cancelled",
            ));
        }
        let n = self.inner.read(buf)?;
        self.total_read = self.total_read.saturating_add(n as u64);
        self.hashed_bytes.store(self.total_read, Ordering::Relaxed);
        Ok(n)
    }
}
