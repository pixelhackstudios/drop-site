use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use iroh_io::{AsyncSliceReader, AsyncStreamReader, AsyncStreamWriter};
use tokio::sync::Notify;

use crate::{TransferDataSink, TransferDataSource, TransferError};

pub const DEFAULT_SLAB_BYTES: usize = 256 * 1024;
pub const OUTBOARD_SLAB_BYTES: usize = 64 * 1024;
/// Exact explicit application-owned buffer capacities (`INV-PERF-03`, `P1-13`):
/// - Sender prep: 256 KiB source BufReader + 256 KiB outboard BufWriter = 512 KiB.
/// - Sender stream: 256 KiB source slab + 64 KiB outboard slab + 256 KiB wire slab = 576 KiB.
/// - Receiver stream: 256 KiB wire slab + 256 KiB staged file write slab = 512 KiB.
pub const SENDER_PREP_BUFFER_BYTES: usize = 2 * DEFAULT_SLAB_BYTES;
pub const SENDER_STREAM_BUFFER_BYTES: usize = 2 * DEFAULT_SLAB_BYTES + OUTBOARD_SLAB_BYTES;
pub const RECEIVER_STREAM_BUFFER_BYTES: usize = 2 * DEFAULT_SLAB_BYTES;

/// Deterministic blocking-I/O suspension hooks for `P1-15` cancellation-lifetime regression tests.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct StreamIoFaultHooks {
    pub read_delay_ms: u64,
    pub write_delay_ms: u64,
    pub sync_delay_ms: u64,
}

/// Tracks active `spawn_blocking` filesystem workers so cancellation paths can asynchronously join
/// all in-flight blocking I/O before releasing staging directories or reporting cleanup complete (`P1-15`).
#[derive(Default)]
pub struct BlockingIoTracker {
    active: AtomicUsize,
    idle: Notify,
}

impl BlockingIoTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn begin(self: &Arc<Self>) -> BlockingIoToken {
        self.active.fetch_add(1, Ordering::SeqCst);
        BlockingIoToken(self.clone())
    }
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
    /// Race-free asynchronous wait until every spawned blocking worker has actually exited.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub struct BlockingIoToken(Arc<BlockingIoTracker>);
impl Drop for BlockingIoToken {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Bounded-RAM sliding-window `AsyncSliceReader` over an open `std::fs::File`.
/// Every `spawn_blocking` refill captures both a `BlockingIoToken` and an `Arc<P>` permit clone
/// so buffer/file permits remain owned until the blocking OS read actually terminates (`P1-15`).
pub(crate) struct SlabFileSliceReader<P: Send + Sync + 'static> {
    file: Arc<Mutex<File>>,
    permits: Arc<P>,
    tracker: Arc<BlockingIoTracker>,
    read_delay_ms: u64,
    total_len: u64,
    window_cap: usize,
    win_offset: u64,
    win_buf: Vec<u8>,
    cancel: Arc<AtomicBool>,
}

impl<P: Send + Sync + 'static> SlabFileSliceReader<P> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        file: File,
        total_len: u64,
        window_cap: usize,
        cancel: Arc<AtomicBool>,
        permits: Arc<P>,
        tracker: Arc<BlockingIoTracker>,
        read_delay_ms: u64,
    ) -> Self {
        Self {
            file: Arc::new(Mutex::new(file)),
            permits,
            tracker,
            read_delay_ms,
            total_len,
            window_cap: window_cap.max(4096),
            win_offset: 0,
            win_buf: Vec::new(),
            cancel,
        }
    }

    async fn read_slice_async(&mut self, offset: u64, len: usize) -> io::Result<Bytes> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "transfer cancelled",
            ));
        }
        if offset >= self.total_len || len == 0 {
            return Ok(Bytes::new());
        }
        let max_avail = (self.total_len - offset) as usize;
        let want = len.min(max_avail);

        let win_end = self.win_offset.saturating_add(self.win_buf.len() as u64);
        if offset >= self.win_offset && offset.saturating_add(want as u64) <= win_end {
            let start = (offset - self.win_offset) as usize;
            return Ok(Bytes::copy_from_slice(&self.win_buf[start..start + want]));
        }

        let read_len = want.max(self.window_cap).min(max_avail);
        let file = self.file.clone();
        let mut buf = std::mem::take(&mut self.win_buf);
        let cancel = self.cancel.clone();
        let token = self.tracker.begin();
        let permits = self.permits.clone();
        let delay_ms = self.read_delay_ms;

        let filled_buf = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
            let (_token, _permits) = (token, permits);
            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "transfer cancelled",
                ));
            }
            buf.resize(read_len, 0);
            let mut guard = file
                .lock()
                .map_err(|_| io::Error::other("slab reader file mutex poisoned"))?;
            guard.seek(SeekFrom::Start(offset))?;
            let mut filled = 0;
            while filled < read_len {
                let n = guard.read(&mut buf[filled..read_len])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            buf.truncate(filled);
            Ok(buf)
        })
        .await
        .map_err(|e| io::Error::other(format!("blocking slab read task failed: {e}")))??;

        self.win_buf = filled_buf;
        self.win_offset = offset;
        let take = want.min(self.win_buf.len());
        Ok(Bytes::copy_from_slice(&self.win_buf[..take]))
    }
}

impl<P: Send + Sync + 'static> AsyncSliceReader for SlabFileSliceReader<P> {
    async fn read_at(&mut self, offset: u64, len: usize) -> io::Result<Bytes> {
        self.read_slice_async(offset, len).await
    }

    async fn size(&mut self) -> io::Result<u64> {
        Ok(self.total_len)
    }
}

/// Coalescing `256 KiB` slab writer adapting `TransferDataSink` to `iroh_io::AsyncStreamWriter`.
pub(crate) struct SlabStreamWriter<'a, S: TransferDataSink> {
    sink: &'a mut S,
    buf: Vec<u8>,
    slab_cap: usize,
    cancel: Arc<AtomicBool>,
    bytes_sent: Arc<AtomicU64>,
}

impl<'a, S: TransferDataSink> SlabStreamWriter<'a, S> {
    pub fn new(
        sink: &'a mut S,
        slab_cap: usize,
        cancel: Arc<AtomicBool>,
        bytes_sent: Arc<AtomicU64>,
    ) -> Self {
        Self {
            sink,
            buf: Vec::with_capacity(slab_cap),
            slab_cap,
            cancel,
            bytes_sent,
        }
    }

    pub async fn flush(&mut self) -> Result<(), TransferError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        if !self.buf.is_empty() {
            self.sink.write_all(&self.buf).await?;
            self.bytes_sent
                .fetch_add(self.buf.len() as u64, Ordering::Relaxed);
            self.buf.clear();
        }
        Ok(())
    }

    pub async fn write_all_buffered(&mut self, data: &[u8]) -> Result<(), TransferError> {
        self.push_bytes(data)
            .await
            .map_err(|e| map_slab_io(e, &self.cancel, "buffered stream write"))
    }

    async fn push_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "transfer cancelled",
            ));
        }
        if self.buf.len() + data.len() >= self.slab_cap {
            if !self.buf.is_empty() {
                self.sink.write_all(&self.buf).await.map_err(to_io_err)?;
                self.bytes_sent
                    .fetch_add(self.buf.len() as u64, Ordering::Relaxed);
                self.buf.clear();
            }
            if data.len() >= self.slab_cap {
                self.sink.write_all(data).await.map_err(to_io_err)?;
                self.bytes_sent
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                return Ok(());
            }
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }
}

impl<S: TransferDataSink> AsyncStreamWriter for SlabStreamWriter<'_, S> {
    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.push_bytes(data).await
    }
    async fn write_bytes(&mut self, data: Bytes) -> io::Result<()> {
        self.push_bytes(&data).await
    }
    async fn sync(&mut self) -> io::Result<()> {
        self.flush().await.map_err(to_io_err)
    }
}

/// Buffered `256 KiB` slab reader adapting `TransferDataSource` to `iroh_io::AsyncStreamReader`.
pub(crate) struct SlabStreamReader<'a, S: TransferDataSource> {
    source: &'a mut S,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    cancel: Arc<AtomicBool>,
}

impl<'a, S: TransferDataSource> SlabStreamReader<'a, S> {
    pub fn new(source: &'a mut S, slab_cap: usize, cancel: Arc<AtomicBool>) -> Self {
        Self {
            source,
            buf: vec![0u8; slab_cap],
            pos: 0,
            filled: 0,
            cancel,
        }
    }

    async fn read_exact_into(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "transfer cancelled",
                ));
            }
            if self.pos < self.filled {
                let take = dst.len().min(self.filled - self.pos);
                dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                dst = &mut dst[take..];
                continue;
            }
            self.pos = 0;
            self.filled = 0;
            match self.source.read(&mut self.buf).await.map_err(to_io_err)? {
                Some(0) | None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in Bao stream",
                    ));
                }
                Some(n) => self.filled = n,
            }
        }
        Ok(())
    }

    pub async fn read_exact_bytes(&mut self, dst: &mut [u8]) -> Result<(), TransferError> {
        self.read_exact_into(dst).await.map_err(|e| {
            match map_slab_io(e, &self.cancel, "stream header read") {
                TransferError::Cancelled => TransferError::Cancelled,
                TransferError::Io(msg) => TransferError::IntegrityMismatch(msg),
                other => other,
            }
        })
    }

    pub async fn verify_clean_eof(self) -> Result<(), TransferError> {
        if self.pos < self.filled {
            return Err(TransferError::IntegrityMismatch(
                "unexpected trailing bytes after Bao stream".into(),
            ));
        }
        let mut probe = [0u8; 1];
        match self.source.read(&mut probe).await? {
            None | Some(0) => Ok(()),
            Some(_) => Err(TransferError::IntegrityMismatch(
                "unexpected trailing bytes after Bao stream".into(),
            )),
        }
    }
}

impl<S: TransferDataSource> AsyncStreamReader for SlabStreamReader<'_, S> {
    async fn read_bytes(&mut self, len: usize) -> io::Result<Bytes> {
        let mut out = vec![0u8; len];
        self.read_exact_into(&mut out).await?;
        Ok(Bytes::from(out))
    }
    async fn read<const L: usize>(&mut self) -> io::Result<[u8; L]> {
        let mut out = [0u8; L];
        self.read_exact_into(&mut out).await?;
        Ok(out)
    }
}

fn to_io_err(err: TransferError) -> io::Error {
    match err {
        TransferError::Cancelled => {
            io::Error::new(io::ErrorKind::ConnectionAborted, "transfer cancelled")
        }
        other => io::Error::other(other.to_string()),
    }
}
fn map_slab_io(e: io::Error, cancel: &AtomicBool, label: &str) -> TransferError {
    if e.kind() == io::ErrorKind::ConnectionAborted || cancel.load(Ordering::Relaxed) {
        TransferError::Cancelled
    } else {
        TransferError::Io(format!("{label} failed: {e}"))
    }
}
