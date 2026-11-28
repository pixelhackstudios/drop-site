use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ErrorCode, FolderCancel, FolderErrorFrame, FolderMessage, FolderReject,
    MAX_CONTROL_FRAME_BYTES, ProtocolError, ReceiverFolderFsm, SenderFolderFsm,
    TransferCancelReason, TransferId, TransferRejectReason, decode_canonical_bounded,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, StagedFolderTransfer, TransferDataSource, TransferError,
};
use dropsite_transport::{IrohRecvStream, IrohSendStream, TransportError};

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::TransferState;
use crate::transfer_stream_recv_fin::record_staging_cleanup_error;
use crate::wire::write_cbor_frame_with_timeout;

/// Cancellation-safe canonical CBOR control reader for `STREAM_KIND_FOLDER_CONTROL` (`0x06`).
pub(crate) struct FolderControlFrameReader {
    recv: IrohRecvStream,
    max_bytes: usize,
    len_buf: [u8; 4],
    len_read: usize,
    body_buf: Vec<u8>,
    body_read: usize,
}

impl FolderControlFrameReader {
    pub fn new(recv: IrohRecvStream, max_bytes: usize) -> Self {
        Self { recv, max_bytes, len_buf: [0; 4], len_read: 0, body_buf: Vec::new(), body_read: 0 }
    }

    pub async fn next_frame(&mut self) -> Result<FolderMessage, CoreError> {
        while self.len_read < 4 {
            match self.recv.read(&mut self.len_buf[self.len_read..]).await? {
                Some(0) | None => {
                    return Err(TransportError::Stream("folder control stream closed (EOF)".into()).into());
                }
                Some(n) => self.len_read += n,
            }
        }
        let body_len = u32::from_be_bytes(self.len_buf) as usize;
        if body_len == 0 || body_len > self.max_bytes {
            self.len_read = 0;
            return Err(ProtocolError::FrameTooLarge { actual: body_len, limit: self.max_bytes }.into());
        }
        if self.body_buf.len() != body_len {
            self.body_buf.resize(body_len, 0);
            self.body_read = 0;
        }
        while self.body_read < body_len {
            match self.recv.read(&mut self.body_buf[self.body_read..]).await? {
                Some(0) | None => {
                    return Err(TransportError::Stream("folder control stream truncated mid-frame".into()).into());
                }
                Some(n) => self.body_read += n,
            }
        }
        let decoded: FolderMessage = decode_canonical_bounded(&self.body_buf, self.max_bytes)?;
        self.len_read = 0;
        self.body_read = 0;
        self.body_buf.clear();
        Ok(decoded)
    }

    pub async fn next_frame_with_timeout(&mut self, deadline: Duration) -> Result<FolderMessage, CoreError> {
        tokio::time::timeout(deadline, self.next_frame())
            .await
            .map_err(|_| CoreError::TimedOut("read folder control frame timed out".into()))?
    }
}

/// `TransferDataSource` replaying `[u32 len][FolderDataHeader]` bytes before streaming `IrohRecvStream`.
pub(crate) struct PrefixedIrohTransferSource<'a> {
    prefix: Vec<u8>,
    pos: usize,
    recv: &'a mut IrohRecvStream,
}

impl<'a> PrefixedIrohTransferSource<'a> {
    pub fn new(prefix: Vec<u8>, recv: &'a mut IrohRecvStream) -> Self {
        Self { prefix, pos: 0, recv }
    }
}

impl TransferDataSource for PrefixedIrohTransferSource<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        if self.pos < self.prefix.len() {
            let take = buf.len().min(self.prefix.len() - self.pos);
            buf[..take].copy_from_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            return Ok(Some(take));
        }
        self.recv.read(buf).await.map_err(|e| TransferError::Io(format!("folder transport recv failed: {e}")))
    }
}

pub(crate) async fn send_folder_reject(
    send: &mut IrohSendStream,
    transfer_id: TransferId,
    reason: TransferRejectReason,
    timeout: Duration,
) {
    let msg = FolderMessage::Reject(FolderReject { transfer_id, reason });
    let _ = write_cbor_frame_with_timeout(send, &msg, MAX_CONTROL_FRAME_BYTES, timeout).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
}

pub(crate) async fn send_folder_cancel(
    send: &mut IrohSendStream,
    transfer_id: TransferId,
    reason: TransferCancelReason,
    timeout: Duration,
) {
    let msg = FolderMessage::Cancel(FolderCancel { transfer_id, reason });
    let _ = write_cbor_frame_with_timeout(send, &msg, MAX_CONTROL_FRAME_BYTES, timeout).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
}

pub(crate) async fn send_folder_protocol_error(
    send: &mut IrohSendStream,
    transfer_id: Option<TransferId>,
    code: ErrorCode,
    detail: &str,
    timeout: Duration,
) {
    let err = FolderMessage::Error(FolderErrorFrame { transfer_id, code, detail: detail.into() });
    let _ = write_cbor_frame_with_timeout(send, &err, MAX_CONTROL_FRAME_BYTES, timeout).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), send.wait_acknowledged()).await;
}

pub(crate) async fn classify_folder_read_error(
    err: CoreError,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    context: &str,
) -> TransferState {
    match err {
        CoreError::Protocol(e) => {
            send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "malformed folder control frame", timeout).await;
            TransferState::Failed { reason: format!("ProtocolViolation during {context}: {e}") }
        }
        CoreError::TimedOut(msg) => TransferState::Failed { reason: format!("timeout during {context}: {msg}") },
        other => TransferState::Cancelled { reason: format!("peer closed during {context}: {other}") },
    }
}

pub(crate) async fn handle_terminal_or_bad_folder_recv_msg(
    fsm: &mut ReceiverFolderFsm,
    msg: &FolderMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", timeout).await;
        return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
    }
    match msg {
        FolderMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled { reason: format!("{:?}", c.reason) },
            Err(e) => {
                send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid folder cancel frame", timeout).await;
                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
            }
        },
        FolderMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed { reason: format!("{:?}: {}", err.code, err.detail) },
            Err(e) => {
                send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid folder error frame", timeout).await;
                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
            }
        },
        _ => {
            send_folder_protocol_error(send, Some(tid), ErrorCode::InvalidStateTransition, "unexpected receiver folder frame", timeout).await;
            TransferState::Failed { reason: format!("ProtocolViolation: unexpected folder frame in {phase}") }
        }
    }
}

pub(crate) async fn handle_terminal_or_bad_folder_sender_msg(
    fsm: &mut SenderFolderFsm,
    msg: &FolderMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "bounds violation", timeout).await;
        return TransferState::Failed { reason: format!("ProtocolViolation: {e}") };
    }
    match msg {
        FolderMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled { reason: format!("{:?}", c.reason) },
            Err(e) => {
                send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid folder cancel frame", timeout).await;
                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
            }
        },
        FolderMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed { reason: format!("{:?}: {}", err.code, err.detail) },
            Err(e) => {
                send_folder_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid folder error frame", timeout).await;
                TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
            }
        },
        _ => {
            send_folder_protocol_error(send, Some(tid), ErrorCode::InvalidStateTransition, "unexpected sender folder frame", timeout).await;
            TransferState::Failed { reason: format!("ProtocolViolation: unexpected folder frame in {phase}") }
        }
    }
}

pub(crate) async fn check_folder_auth_or_cancel(
    shared: &Arc<RuntimeShared>,
    local_id: u64,
    peer_id: DeviceId,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
) -> Option<TransferState> {
    let auth = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(local_id, || shared.trust.is_trusted(&peer_id).unwrap_or(false))
    };
    match auth {
        Ok(()) => None,
        Err(RegisterError::NotTrusted) => {
            send_folder_cancel(send, tid, TransferCancelReason::TrustRevoked, timeout).await;
            Some(TransferState::Cancelled { reason: "TrustRevoked".into() })
        }
        Err(RegisterError::Cancelled(r)) => {
            send_folder_cancel(send, tid, r, timeout).await;
            Some(TransferState::Cancelled { reason: format!("{r:?}") })
        }
        Err(_) => Some(TransferState::Cancelled { reason: "transfer unregistered".into() }),
    }
}

pub(crate) async fn cleanup_staged_folder_async(
    shared: &Arc<RuntimeShared>,
    root: Arc<ConfinedReceiveRoot>,
    staged: StagedFolderTransfer,
) {
    let key = staged.staging_key.clone();
    match tokio::task::spawn_blocking(move || staged.cleanup(&root)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => record_staging_cleanup_error(shared, &key, e.to_string()).await,
        Err(e) => record_staging_cleanup_error(shared, &key, format!("folder cleanup worker panicked: {e}")).await,
    }
}
