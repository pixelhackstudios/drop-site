use std::time::Duration;

use dropsite_protocol::folder_resume::{FolderResumeFrame, FolderResumeMessage};
use dropsite_protocol::{
    FolderManifestChunk, FolderMessage, MAX_CONTROL_FRAME_BYTES, ProtocolError,
    TransferCancelReason, TransferId, decode_canonical_bounded, encode_cde_bounded,
};
use dropsite_transfers::{
    BudgetedManifestChunk, ManifestMemoryPermit, ResourceBudgetManager, TransferError,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream, TransportError};
use tokio::sync::watch;

use crate::CoreError;
use crate::transfer_io::ControlWriteAbort;

/// Transient scratch budget for `encode_cde_bounded` + `[u32 len][cbor]` framing of a manifest
/// chunk (`Value::Bytes` copy + doubling `Vec` output + `frame` assembly + CBOR map metadata).
pub(crate) fn encode_frame_scratch_bytes(payload_len: usize) -> usize {
    payload_len.saturating_mul(4).saturating_add(64 * 1024)
}

/// Transient scratch budget for `decode_canonical_bounded` on a `FolderMessage` control frame
/// (`ciborium::Value` + deserialized `FolderMessage` + round-trip canonical re-encode + worst-case
/// 1,024-item CBOR collection overhead, `P1-01`).
pub(crate) fn decode_frame_scratch_bytes(body_len: usize) -> usize {
    body_len.saturating_mul(6).saturating_add(192 * 1024)
}

fn retained_folder_msg_bytes(msg: &FolderMessage) -> usize {
    match msg {
        FolderMessage::ManifestChunk(c) => c.data.capacity().max(c.data.len()).saturating_add(256),
        FolderMessage::Resume(FolderResumeFrame {
            message: FolderResumeMessage::Catalog(c),
            ..
        }) => c.roots.capacity().saturating_add(512),
        FolderMessage::Resume(FolderResumeFrame {
            message: FolderResumeMessage::Prepare(c),
            ..
        }) => c.offer.root_name.capacity().saturating_add(512),
        FolderMessage::Resume(FolderResumeFrame {
            message: FolderResumeMessage::Repair(repair),
            ..
        }) => repair
            .ranges
            .capacity()
            .saturating_mul(std::mem::size_of::<
                dropsite_protocol::file_resume::MissingFileRange,
            >())
            .saturating_add(512),
        FolderMessage::Offer(o) => o.root_name.capacity().saturating_add(512),
        FolderMessage::Error(e) => e.detail.capacity().saturating_add(512),
        _ => 512,
    }
}

/// Encode a canonical CBOR control frame into a single `[u32 BE len][cbor]` buffer.
pub(crate) fn encode_framed_cbor(
    msg: &FolderMessage,
    max_bytes: usize,
) -> Result<Vec<u8>, CoreError> {
    let body = encode_cde_bounded(msg, max_bytes)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Zero-copy, fully budgeted wire-frame serializer for `BudgetedManifestChunk` (`P1-01`).
///
/// Consumes `chunk` without duplicating its payload `Vec<u8>`, reserves transient CBOR encode +
/// framing scratch under `budgets`, drops the original chunk and its permit once encoded, and
/// shrinks the wire-frame permit down to the serialized frame's actual heap capacity.
#[doc(hidden)]
pub fn encode_budgeted_manifest_chunk_frame(
    tid: TransferId,
    chunk: BudgetedManifestChunk,
    budgets: &ResourceBudgetManager,
) -> Result<(Vec<u8>, u64, ManifestMemoryPermit), CoreError> {
    let (seq, data, is_last, chunk_permit) = chunk.into_parts();
    let chunk_len = data.len() as u64;
    let mut wire_permit =
        budgets.try_reserve_manifest_memory(encode_frame_scratch_bytes(data.len()))?;
    let msg = FolderMessage::ManifestChunk(FolderManifestChunk {
        transfer_id: tid,
        seq,
        data,
        is_last,
    });
    let frame = encode_framed_cbor(&msg, MAX_CONTROL_FRAME_BYTES)?;
    drop(msg);
    drop(chunk_permit);
    wire_permit.shrink_to(frame.capacity().max(frame.len()));
    Ok((frame, chunk_len, wire_permit))
}

/// Decoded folder control message paired with its live `ManifestMemoryPermit` (`P1-01`).
#[doc(hidden)]
pub struct BudgetedFolderFrame {
    pub msg: FolderMessage,
    pub _permit: ManifestMemoryPermit,
}

/// Cancellation-safe, memory-budgeted canonical CBOR control reader for
/// `STREAM_KIND_FOLDER_CONTROL` (`0x06`, `P1-01`).
#[doc(hidden)]
pub struct FolderControlFrameReader {
    recv: IrohRecvStream,
    max_bytes: usize,
    budgets: ResourceBudgetManager,
    len_buf: [u8; 4],
    len_read: usize,
    body_buf: Vec<u8>,
    body_read: usize,
    body_permit: Option<ManifestMemoryPermit>,
}

impl FolderControlFrameReader {
    pub fn new(recv: IrohRecvStream, max_bytes: usize, budgets: ResourceBudgetManager) -> Self {
        Self {
            recv,
            max_bytes,
            budgets,
            len_buf: [0; 4],
            len_read: 0,
            body_buf: Vec::new(),
            body_read: 0,
            body_permit: None,
        }
    }

    pub async fn next_frame(&mut self) -> Result<BudgetedFolderFrame, CoreError> {
        while self.len_read < 4 {
            match self.recv.read(&mut self.len_buf[self.len_read..]).await? {
                Some(0) | None => {
                    return Err(TransportError::Stream(
                        "folder control stream closed (EOF)".into(),
                    )
                    .into());
                }
                Some(n) => self.len_read += n,
            }
        }
        let body_len = u32::from_be_bytes(self.len_buf) as usize;
        if body_len == 0 || body_len > self.max_bytes {
            self.len_read = 0;
            return Err(ProtocolError::FrameTooLarge {
                actual: body_len,
                limit: self.max_bytes,
            }
            .into());
        }
        if self.body_permit.is_none() {
            let permit = self.budgets.try_reserve_manifest_memory(body_len)?;
            self.body_buf = vec![0u8; body_len];
            self.body_read = 0;
            self.body_permit = Some(permit);
        }
        while self.body_read < body_len {
            match self.recv.read(&mut self.body_buf[self.body_read..]).await? {
                Some(0) | None => {
                    self.clear_partial_body();
                    return Err(TransportError::Stream(
                        "folder control stream truncated mid-frame".into(),
                    )
                    .into());
                }
                Some(n) => self.body_read += n,
            }
        }
        let mut decode_permit = self
            .budgets
            .try_reserve_manifest_memory(decode_frame_scratch_bytes(body_len))?;
        let decode_res = decode_canonical_bounded::<FolderMessage>(&self.body_buf, self.max_bytes);
        self.clear_partial_body();
        let decoded = decode_res?;
        decode_permit.shrink_to(retained_folder_msg_bytes(&decoded));
        Ok(BudgetedFolderFrame {
            msg: decoded,
            _permit: decode_permit,
        })
    }

    pub async fn next_frame_with_timeout(
        &mut self,
        deadline: Duration,
    ) -> Result<BudgetedFolderFrame, CoreError> {
        tokio::time::timeout(deadline, self.next_frame())
            .await
            .map_err(|_| CoreError::TimedOut("read folder control frame timed out".into()))?
    }

    fn clear_partial_body(&mut self) {
        self.len_read = 0;
        self.body_read = 0;
        self.body_buf = Vec::new();
        self.body_permit = None;
    }
}

/// Framing-safe writer for `STREAM_KIND_FOLDER_CONTROL` (`0x06`, `P1-05`).
///
/// Tracks in-progress framed writes across `tokio::select!` cancellation and timeouts. Once a
/// framed write has started and is interrupted before completion, the writer poisons and resets
/// the underlying QUIC stream so no subsequent control message can ever be interleaved after a
/// partial frame.
#[doc(hidden)]
pub struct FolderControlFrameWriter {
    send: IrohSendStream,
    max_bytes: usize,
    write_in_progress: bool,
    poisoned: bool,
}

impl FolderControlFrameWriter {
    pub fn new(send: IrohSendStream, max_bytes: usize) -> Self {
        Self {
            send,
            max_bytes,
            write_in_progress: false,
            poisoned: false,
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned || self.write_in_progress
    }

    pub fn reset(&mut self, code: u32) {
        self.poisoned = true;
        self.write_in_progress = false;
        let _ = self.send.reset(code);
    }

    /// If a previously polled write was interrupted mid-flight (e.g. by another `tokio::select!`
    /// branch), immediately reset the stream so no subsequent frame can corrupt framing (`P1-05`).
    pub fn abort_if_dirty(&mut self, code: u32) -> bool {
        if self.is_poisoned() {
            self.reset(code);
            true
        } else {
            false
        }
    }

    async fn write_frame_bytes_inner(
        &mut self,
        frame: &[u8],
        timeout: Duration,
    ) -> Result<(), CoreError> {
        if self.is_poisoned() {
            self.reset(4);
            return Err(TransportError::Stream(
                "folder control stream poisoned by interrupted write".into(),
            )
            .into());
        }
        self.write_in_progress = true;
        let res = tokio::time::timeout(timeout, self.send.write_all(frame)).await;
        match res {
            Ok(Ok(())) => {
                self.write_in_progress = false;
                Ok(())
            }
            Ok(Err(e)) => {
                self.reset(4);
                Err(e.into())
            }
            Err(_) => {
                self.reset(4);
                Err(CoreError::TimedOut(
                    "write folder control frame timed out".into(),
                ))
            }
        }
    }

    pub async fn write_cbor(
        &mut self,
        msg: &FolderMessage,
        timeout: Duration,
    ) -> Result<(), CoreError> {
        if self.is_poisoned() {
            self.reset(4);
            return Err(TransportError::Stream("folder control stream poisoned".into()).into());
        }
        let frame = encode_framed_cbor(msg, self.max_bytes)?;
        self.write_frame_bytes_inner(&frame, timeout).await
    }

    pub async fn write_raw_frame(
        &mut self,
        frame: &[u8],
        timeout: Duration,
    ) -> Result<(), CoreError> {
        self.write_frame_bytes_inner(frame, timeout).await
    }

    pub(crate) async fn write_cbor_cancellable(
        &mut self,
        msg: &FolderMessage,
        timeout: Duration,
        cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    ) -> Result<(), ControlWriteAbort> {
        let initial_cancel = *cancel_rx.borrow();
        if let Some(reason) = initial_cancel {
            self.abort_if_dirty(4);
            return Err(ControlWriteAbort::Cancelled(reason));
        }
        let frame = encode_framed_cbor(msg, self.max_bytes).map_err(ControlWriteAbort::Error)?;
        self.write_raw_frame_cancellable(&frame, timeout, cancel_rx)
            .await
    }

    pub(crate) async fn write_raw_frame_cancellable(
        &mut self,
        frame: &[u8],
        timeout: Duration,
        cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
    ) -> Result<(), ControlWriteAbort> {
        let initial_cancel = *cancel_rx.borrow();
        if let Some(reason) = initial_cancel {
            self.abort_if_dirty(4);
            return Err(ControlWriteAbort::Cancelled(reason));
        }
        tokio::select! {
            biased;
            Ok(()) = cancel_rx.changed() => {
                let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
                self.reset(4);
                Err(ControlWriteAbort::Cancelled(reason))
            }
            res = self.write_frame_bytes_inner(frame, timeout) => res.map_err(ControlWriteAbort::Error),
        }
    }

    /// Write a terminal control frame (`Reject`, `Cancel`, `Error`, `Complete`) and finish cleanly.
    /// If the stream was previously interrupted mid-frame, resets the stream instead of writing.
    pub async fn write_terminal_and_finish(&mut self, msg: &FolderMessage, timeout: Duration) {
        if self.is_poisoned() {
            self.reset(4);
            return;
        }
        if self.write_cbor(msg, timeout).await.is_ok() {
            let _ = self.send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(250), self.send.wait_acknowledged())
                .await;
        }
    }
}

/// Convert a `CoreError` from `FolderControlFrameReader` into a concise budget indicator when needed.
pub(crate) fn is_budget_error(err: &CoreError) -> bool {
    matches!(err, CoreError::Transfer(TransferError::BudgetExceeded(_)))
}
