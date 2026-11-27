use std::path::PathBuf;
use std::time::{Duration, Instant};

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, TransferCancelReason, TransferId,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, RecoveryOutcome, STAGING_DIR_NAME, TransferDataSink, TransferDataSource,
    TransferError, recover_all_finalizing,
};
use dropsite_transport::{IrohConnection, IrohRecvStream, IrohSendStream};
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

/// Transport-to-transfers adapter for unidirectional Bao data send streams.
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

/// Transport-to-transfers adapter for unidirectional Bao data receive streams.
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

/// Write a control CBOR frame while watching `cancel_rx`.
/// If cancelled mid-write, resets the control stream (`send.reset(4)`) instead of appending a
/// `TransferCancel` onto a potentially partial frame (prevents wire corruption).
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

/// Classify a control-stream read error: malformed/oversized CBOR (`CoreError::Protocol`) is a
/// protocol failure (`TransferState::Failed`), whereas transport EOF/reset is a peer closure.
pub(crate) async fn classify_control_read_error(
    err: CoreError,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: Duration,
    context: &str,
) -> TransferState {
    match err {
        CoreError::Protocol(e) => {
            send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "malformed control frame", timeout).await;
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

/// Update active transfer state in `CoreSnapshot` and broadcast `TransferStateChanged`.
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

/// Coalesced progress tracker emitting `CoreEvent::TransferProgress` at most every `50 ms` or `1 MiB`.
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

/// Token bucket rate-limiting inbound `PrepareProgress` frames (max 1/s sustained, burst 2).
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

/// Recover any interrupted post-rename transfers on startup ONLY if `.dropsite-staging` already
/// exists (ensuring zero filesystem mutations to `receive_dir` prior to explicit user consent).
pub(crate) async fn run_startup_recovery(
    receive_dir: Option<PathBuf>,
) -> Result<Vec<(String, RecoveryOutcome)>, CoreError> {
    let Some(dir) = receive_dir else {
        return Ok(Vec::new());
    };
    tokio::task::spawn_blocking(move || {
        if !dir.join(STAGING_DIR_NAME).is_dir() {
            return Ok(Vec::new());
        }
        let root = ConfinedReceiveRoot::open(&dir)?;
        let outcomes = recover_all_finalizing(&root)?;
        Ok::<_, TransferError>(outcomes)
    })
    .await
    .map_err(|e| CoreError::Transfer(TransferError::Io(format!("recovery task failed: {e}"))))?
    .map_err(CoreError::from)
}
