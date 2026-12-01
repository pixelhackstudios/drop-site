use std::path::PathBuf;
use std::time::{Duration, Instant};

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, ProtocolError, TransferCancelReason, TransferId,
    TransferMessage, decode_bounded, decode_canonical_bounded_with_limits,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, RecoveryReport, ResourceBudgetManager, STAGING_DIR_NAME, TransferDataSink,
    TransferDataSource, TransferError, recover_all_staging_for_receiver,
};
use dropsite_transport::{IrohConnection, IrohRecvStream, IrohSendStream, TransportError};
use serde::Serialize;
use tokio::sync::watch;

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_inbound_active::send_protocol_error;
use crate::transfer_state::{TransferState, TransferView};
use crate::wire::write_cbor_frame_with_timeout;

pub const PROGRESS_COALESCE_INTERVAL: Duration = Duration::from_millis(50);
pub const PROGRESS_COALESCE_BYTES: u64 = 1024 * 1024;
pub const PREPARE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

/// Cancellation-safe framed control reader preserving partial length/payload bytes across
/// `tokio::select!` branches AND lifecycle phase transitions (Prep → Ready → Streaming → Finalizing).
pub(crate) struct ControlFrameReader {
    recv: IrohRecvStream,
    max_bytes: usize,
    len_buf: [u8; 4],
    len_read: usize,
    body_buf: Vec<u8>,
    body_read: usize,
}

impl ControlFrameReader {
    pub fn new(recv: IrohRecvStream, max_bytes: usize) -> Self {
        Self {
            recv,
            max_bytes,
            len_buf: [0u8; 4],
            len_read: 0,
            body_buf: Vec::new(),
            body_read: 0,
        }
    }

    pub async fn next_frame(&mut self) -> Result<TransferMessage, CoreError> {
        while self.len_read < 4 {
            match self.recv.read(&mut self.len_buf[self.len_read..]).await? {
                Some(0) | None => {
                    return Err(TransportError::Stream("control stream closed (EOF)".into()).into());
                }
                Some(n) => self.len_read += n,
            }
        }
        let body_len = u32::from_be_bytes(self.len_buf) as usize;
        if body_len > self.max_bytes {
            self.len_read = 0;
            return Err(ProtocolError::FrameTooLarge {
                actual: body_len,
                limit: self.max_bytes,
            }
            .into());
        }
        if self.body_buf.len() != body_len {
            self.body_buf.resize(body_len, 0);
            self.body_read = 0;
        }
        while self.body_read < body_len {
            match self.recv.read(&mut self.body_buf[self.body_read..]).await? {
                Some(0) | None => {
                    return Err(TransportError::Stream(
                        "control stream truncated mid-frame".into(),
                    )
                    .into());
                }
                Some(n) => self.body_read += n,
            }
        }
        let decoded: TransferMessage = decode_bounded(&self.body_buf, self.max_bytes)?;
        if matches!(decoded, TransferMessage::Resume(_)) {
            let _: TransferMessage = decode_canonical_bounded_with_limits(
                &self.body_buf,
                self.max_bytes,
                8,
                dropsite_protocol::file_resume_wire::MAX_FILE_RESUME_COLLECTION_ITEMS + 1,
            )?;
        }
        self.len_read = 0;
        self.body_read = 0;
        self.body_buf.clear();
        Ok(decoded)
    }

    pub async fn next_frame_with_timeout(
        &mut self,
        deadline: Duration,
    ) -> Result<TransferMessage, CoreError> {
        tokio::time::timeout(deadline, self.next_frame())
            .await
            .map_err(|_| CoreError::TimedOut("read CBOR control frame timed out".into()))?
    }
}

pub(crate) struct IrohTransferSink<'a>(pub &'a mut IrohSendStream);

impl TransferDataSink for IrohTransferSink<'_> {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), TransferError> {
        self.0
            .write_all(buf)
            .await
            .map_err(|e| TransferError::Io(format!("transport send failed: {e}")))
    }

    fn finish(&mut self) -> Result<(), TransferError> {
        self.0
            .finish()
            .map_err(|e| TransferError::Io(format!("transport finish failed: {e}")))
    }
}

pub(crate) struct IrohTransferSource<'a>(pub &'a mut IrohRecvStream);

impl TransferDataSource for IrohTransferSource<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransferError> {
        self.0
            .read(buf)
            .await
            .map_err(|e| TransferError::Io(format!("transport recv failed: {e}")))
    }
}

pub(crate) async fn open_uni_with_timeout(
    conn: &IrohConnection,
    deadline: Duration,
) -> Result<IrohSendStream, CoreError> {
    tokio::time::timeout(deadline, conn.open_uni())
        .await
        .map_err(|_| CoreError::TimedOut("open_uni stream setup timed out".into()))?
        .map_err(Into::into)
}

pub(crate) enum ControlWriteAbort {
    Cancelled(TransferCancelReason),
    Error(CoreError),
}

pub(crate) async fn write_control_cancellable<T: Serialize>(
    send: &mut IrohSendStream,
    msg: &T,
    timeout: Duration,
    cancel_rx: &mut watch::Receiver<Option<TransferCancelReason>>,
) -> Result<(), ControlWriteAbort> {
    if let Some(reason) = *cancel_rx.borrow() {
        return Err(ControlWriteAbort::Cancelled(reason));
    }
    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            let _ = send.reset(4);
            Err(ControlWriteAbort::Cancelled(reason))
        }
        res = write_cbor_frame_with_timeout(send, msg, MAX_CONTROL_FRAME_BYTES, timeout) => {
            res.map_err(ControlWriteAbort::Error)
        }
    }
}

pub(crate) async fn classify_control_read_error(
    err: CoreError,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    context: &str,
) -> TransferState {
    match err {
        CoreError::Protocol(e) => {
            send_protocol_error(
                send,
                Some(tid),
                ErrorCode::ProtocolViolation,
                "malformed control frame",
                timeout,
            )
            .await;
            TransferState::Failed {
                reason: format!("ProtocolViolation during {context}: {e}"),
            }
        }
        CoreError::TimedOut(msg) => TransferState::Failed {
            reason: format!("timeout during {context}: {msg}"),
        },
        other => TransferState::Cancelled {
            reason: format!("peer closed during {context}: {other}"),
        },
    }
}

pub(crate) async fn publish_transfer_state(
    shared: &std::sync::Arc<RuntimeShared>,
    view: &mut TransferView,
    new_state: TransferState,
) {
    view.state = new_state.clone();
    let seq = mutate_snapshot(shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
        seq,
        local_id: view.local_id,
        transfer_id_hex: view.transfer_id_hex.clone(),
        state: new_state,
    });
}

pub(crate) struct ProgressCoalescer {
    last_emit: Instant,
    last_bytes: u64,
}

impl ProgressCoalescer {
    pub fn new() -> Self {
        Self {
            last_emit: Instant::now(),
            last_bytes: 0,
        }
    }

    pub async fn maybe_emit(
        &mut self,
        shared: &std::sync::Arc<RuntimeShared>,
        view: &mut TransferView,
        current_bytes: u64,
    ) {
        let clamped = current_bytes.min(view.total_bytes);
        if clamped <= self.last_bytes {
            return;
        }
        let delta = clamped - self.last_bytes;
        let elapsed = self.last_emit.elapsed();
        if delta < PROGRESS_COALESCE_BYTES
            && elapsed < PROGRESS_COALESCE_INTERVAL
            && clamped < view.total_bytes
        {
            return;
        }
        self.last_bytes = clamped;
        self.last_emit = Instant::now();
        view.bytes_transferred = clamped;
        let seq = mutate_snapshot(shared, |st| {
            st.active_transfers.insert(view.local_id, view.clone());
        })
        .await;
        let _ = shared.event_tx.send(CoreEvent::TransferProgress {
            seq,
            local_id: view.local_id,
            transfer_id_hex: view.transfer_id_hex.clone(),
            bytes_transferred: clamped,
            total_bytes: view.total_bytes,
        });
    }
}

pub(crate) struct PrepareProgressLimiter {
    tokens: f64,
    last_refill: Instant,
}

impl PrepareProgressLimiter {
    pub fn new() -> Self {
        Self {
            tokens: 2.0,
            last_refill: Instant::now(),
        }
    }

    pub fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let dt = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + dt).min(2.0);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Recover interrupted transfers using Core's authoritative `ResourceBudgetManager` and shared
/// `ConfinedReceiveRoot`, creating `.dropsite-staging` ONLY if it already exists (`P1-02`).
pub(crate) async fn run_startup_recovery(
    receive_dir: Option<PathBuf>,
    budgets: ResourceBudgetManager,
    existing_root: Option<std::sync::Arc<ConfinedReceiveRoot>>,
    receiver: dropsite_identity::DeviceId,
) -> Result<(RecoveryReport, Option<std::sync::Arc<ConfinedReceiveRoot>>), CoreError> {
    if let Some(root) = existing_root {
        let root_c = root.clone();
        let report = tokio::task::spawn_blocking(move || {
            recover_all_staging_for_receiver(&root_c, &budgets, receiver)
        })
        .await
        .map_err(|e| {
            CoreError::Transfer(TransferError::Io(format!("recovery task failed: {e}")))
        })??;
        return Ok((report, Some(root)));
    }
    let Some(dir) = receive_dir else {
        return Ok((RecoveryReport::default(), None));
    };
    tokio::task::spawn_blocking(move || -> Result<_, TransferError> {
        if !dir.join(STAGING_DIR_NAME).is_dir() {
            return Ok((RecoveryReport::default(), None));
        }
        let root = std::sync::Arc::new(ConfinedReceiveRoot::open(&dir)?);
        let report = recover_all_staging_for_receiver(&root, &budgets, receiver)?;
        Ok((report, Some(root)))
    })
    .await
    .map_err(|e| CoreError::Transfer(TransferError::Io(format!("recovery task failed: {e}"))))?
    .map_err(CoreError::from)
}
