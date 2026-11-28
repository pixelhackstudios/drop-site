use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_protocol::{
    ErrorCode, FolderCancel, FolderErrorFrame, FolderMessage, FolderReject, ReceiverFolderFsm,
    SenderFolderFsm, TransferCancelReason, TransferId, TransferRejectReason,
};
use dropsite_transfers::{
    ConfinedReceiveRoot, StagedFolderTransfer, TransferDataSource, TransferError,
};
use dropsite_transport::IrohRecvStream;

use crate::CoreError;
use crate::engine::RuntimeShared;
use crate::folder_wire::is_budget_error;
use crate::transfer_registry::RegisterError;
use crate::transfer_state::TransferState;
use crate::transfer_stream_recv_fin::record_staging_cleanup_error;

pub(crate) use crate::folder_wire::{
    BudgetedFolderFrame, FolderControlFrameReader, FolderControlFrameWriter,
};

/// `TransferDataSource` replaying `[u32 len][FolderDataHeader]` bytes before streaming `IrohRecvStream`.
pub(crate) struct PrefixedIrohTransferSource<'a> {
    prefix: Vec<u8>,
    pos: usize,
    recv: &'a mut IrohRecvStream,
}

impl<'a> PrefixedIrohTransferSource<'a> {
    pub fn new(prefix: Vec<u8>, recv: &'a mut IrohRecvStream) -> Self {
        Self {
            prefix,
            pos: 0,
            recv,
        }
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
        self.recv
            .read(buf)
            .await
            .map_err(|e| TransferError::Io(format!("folder transport recv failed: {e}")))
    }
}

pub(crate) async fn send_folder_reject(
    send: &mut FolderControlFrameWriter,
    transfer_id: TransferId,
    reason: TransferRejectReason,
    timeout: Duration,
) {
    let msg = FolderMessage::Reject(FolderReject {
        transfer_id,
        reason,
    });
    send.write_terminal_and_finish(&msg, timeout).await;
}

pub(crate) async fn send_folder_cancel(
    send: &mut FolderControlFrameWriter,
    transfer_id: TransferId,
    reason: TransferCancelReason,
    timeout: Duration,
) {
    let msg = FolderMessage::Cancel(FolderCancel {
        transfer_id,
        reason,
    });
    send.write_terminal_and_finish(&msg, timeout).await;
}

pub(crate) async fn send_folder_protocol_error(
    send: &mut FolderControlFrameWriter,
    transfer_id: Option<TransferId>,
    code: ErrorCode,
    detail: &str,
    timeout: Duration,
) {
    let err = FolderMessage::Error(FolderErrorFrame {
        transfer_id,
        code,
        detail: detail.into(),
    });
    send.write_terminal_and_finish(&err, timeout).await;
}

pub(crate) async fn classify_folder_read_error(
    err: CoreError,
    send: &mut FolderControlFrameWriter,
    tid: TransferId,
    timeout: Duration,
    context: &str,
) -> TransferState {
    if is_budget_error(&err) {
        send_folder_cancel(send, tid, TransferCancelReason::ResourceLimit, timeout).await;
        return TransferState::Cancelled {
            reason: format!("ResourceLimit during {context}: {err}"),
        };
    }
    match err {
        CoreError::Protocol(e) => {
            send_folder_protocol_error(
                send,
                Some(tid),
                ErrorCode::ProtocolViolation,
                "malformed folder control frame",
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

pub(crate) async fn handle_terminal_or_bad_folder_recv_msg(
    fsm: &mut ReceiverFolderFsm,
    msg: &FolderMessage,
    send: &mut FolderControlFrameWriter,
    tid: TransferId,
    timeout: Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_folder_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "bounds violation",
            timeout,
        )
        .await;
        return TransferState::Failed {
            reason: format!("ProtocolViolation: {e}"),
        };
    }
    match msg {
        FolderMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled {
                reason: format!("{:?}", c.reason),
            },
            Err(e) => {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid folder cancel frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        FolderMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed {
                reason: format!("{:?}: {}", err.code, err.detail),
            },
            Err(e) => {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid folder error frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        _ => {
            send_folder_protocol_error(
                send,
                Some(tid),
                ErrorCode::InvalidStateTransition,
                "unexpected receiver folder frame",
                timeout,
            )
            .await;
            TransferState::Failed {
                reason: format!("ProtocolViolation: unexpected folder frame in {phase}"),
            }
        }
    }
}

pub(crate) async fn handle_terminal_or_bad_folder_sender_msg(
    fsm: &mut SenderFolderFsm,
    msg: &FolderMessage,
    send: &mut FolderControlFrameWriter,
    tid: TransferId,
    timeout: Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_folder_protocol_error(
            send,
            Some(tid),
            ErrorCode::ProtocolViolation,
            "bounds violation",
            timeout,
        )
        .await;
        return TransferState::Failed {
            reason: format!("ProtocolViolation: {e}"),
        };
    }
    match msg {
        FolderMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled {
                reason: format!("{:?}", c.reason),
            },
            Err(e) => {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid folder cancel frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        FolderMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed {
                reason: format!("{:?}: {}", err.code, err.detail),
            },
            Err(e) => {
                send_folder_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid folder error frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        _ => {
            send_folder_protocol_error(
                send,
                Some(tid),
                ErrorCode::InvalidStateTransition,
                "unexpected sender folder frame",
                timeout,
            )
            .await;
            TransferState::Failed {
                reason: format!("ProtocolViolation: unexpected folder frame in {phase}"),
            }
        }
    }
}

pub(crate) async fn check_folder_auth_or_cancel(
    shared: &Arc<RuntimeShared>,
    local_id: u64,
    peer_id: DeviceId,
    send: &mut FolderControlFrameWriter,
    tid: TransferId,
    timeout: Duration,
) -> Option<TransferState> {
    let auth = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(local_id, || {
            shared.trust.is_trusted(&peer_id).unwrap_or(false)
        })
    };
    match auth {
        Ok(()) => None,
        Err(RegisterError::NotTrusted) => {
            send_folder_cancel(send, tid, TransferCancelReason::TrustRevoked, timeout).await;
            Some(TransferState::Cancelled {
                reason: "TrustRevoked".into(),
            })
        }
        Err(RegisterError::Cancelled(r)) => {
            send_folder_cancel(send, tid, r, timeout).await;
            Some(TransferState::Cancelled {
                reason: format!("{r:?}"),
            })
        }
        Err(_) => Some(TransferState::Cancelled {
            reason: "transfer unregistered".into(),
        }),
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
        Err(e) => {
            record_staging_cleanup_error(
                shared,
                &key,
                format!("folder cleanup worker panicked: {e}"),
            )
            .await
        }
    }
}
