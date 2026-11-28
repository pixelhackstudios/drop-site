use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dropsite_protocol::{
    ErrorCode, MAX_CONTROL_FRAME_BYTES, SenderTransferFsm, TransferCancel, TransferCancelReason,
    TransferId, TransferMessage,
};
use dropsite_transfers::{
    OUTBOARD_TEMP_INODES, OutboundPrepPermit, PinnedSourceFile, check_inode_budget,
    check_space_budget, expected_outboard_bytes, same_filesystem,
};
use dropsite_transport::{IrohConnection, IrohSendStream};

use crate::CoreError;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::state::CoreEvent;
use crate::transfer_inbound_active::send_protocol_error;
use crate::transfer_io::{ControlFrameReader, publish_transfer_state};
use crate::transfer_registry::RegisterError;
use crate::transfer_state::{TransferState, TransferView};
use crate::transfer_stream_send::run_sender_streaming;
use crate::wire::write_cbor_frame_with_timeout;

/// Prepare pre-offer pinned source handle and preflight outboard budget BEFORE dialing.
/// Called inside `tokio::task::spawn_blocking` so filesystem I/O never blocks async workers.
pub(crate) fn pin_source_for_send(
    shared: &Arc<RuntimeShared>,
    source_path: &Path,
) -> Result<(PinnedSourceFile, u64), CoreError> {
    let open_permit = shared.budgets.try_acquire_open_file()?;
    let pinned = PinnedSourceFile::open(source_path, open_permit)?;
    let outboard_bytes = expected_outboard_bytes(pinned.total_bytes());
    if outboard_bytes > 0 {
        let temp_dir = std::env::temp_dir();
        let avail = shared.free_space.available_bytes(&temp_dir)?;
        let avail_inodes = shared.free_space.available_inodes(&temp_dir);
        let share_fs = shared
            .config
            .receive_dir
            .as_deref()
            .is_some_and(|r| same_filesystem(&temp_dir, r));
        let bsnap = shared.budgets.snapshot();
        let active_staging_bytes = bsnap
            .reserved_staging_bytes
            .saturating_sub(bsnap.retained_staging_bytes);
        let reserved = if share_fs {
            bsnap
                .reserved_outboard_bytes
                .saturating_add(active_staging_bytes)
        } else {
            bsnap.reserved_outboard_bytes
        };
        let floor = shared.budgets.config().min_free_space_bytes;
        check_space_budget(avail, outboard_bytes, reserved, floor)?;
        if let Some(avail_inodes) = avail_inodes {
            let active_staging_inodes = bsnap
                .reserved_staging_inodes
                .saturating_sub(bsnap.retained_staging_inodes);
            let reserved_inodes = if share_fs {
                bsnap
                    .reserved_outboard_inodes
                    .saturating_add(active_staging_inodes)
            } else {
                bsnap.reserved_outboard_inodes
            };
            let inode_floor = shared.budgets.config().min_free_inodes;
            check_inode_budget(
                avail_inodes,
                OUTBOARD_TEMP_INODES,
                reserved_inodes,
                inode_floor,
            )?;
        }
    }
    Ok((pinned, outboard_bytes))
}

pub(crate) fn allocate_local_transfer_id(shared: &Arc<RuntimeShared>) -> u64 {
    shared
        .next_transfer_local_id
        .fetch_add(1, Ordering::Relaxed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_post_accept_sender(
    shared: &Arc<RuntimeShared>,
    conn: &IrohConnection,
    resume_enabled: bool,
    source_path: &Path,
    pinned: Arc<PinnedSourceFile>,
    prep_permit: OutboundPrepPermit,
    fsm: &mut SenderTransferFsm,
    view: &mut TransferView,
    transfer_id: TransferId,
    outboard_bytes: u64,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    let peer_id = view.peer_device_id;

    let Ok(_active_permit) = shared.budgets.try_acquire_active_transfer() else {
        send_cancel(
            send,
            transfer_id,
            TransferCancelReason::ResourceLimit,
            setup_timeout,
        )
        .await;
        return TransferState::Cancelled {
            reason: "ResourceLimit".into(),
        };
    };
    drop(prep_permit);

    // P1-02: Atomically enforce free-space floor + shared-FS staging/outboard reservation.
    let outboard_permit = if outboard_bytes > 0 {
        let fs = shared.free_space.clone();
        let recv_dir = shared.config.receive_dir.clone();
        let Ok(Ok((avail, avail_inodes, share_fs))) = tokio::task::spawn_blocking(move || {
            let temp_dir = std::env::temp_dir();
            let avail = fs.available_bytes(&temp_dir)?;
            let avail_inodes = fs.available_inodes(&temp_dir);
            let shared_fs = recv_dir
                .as_deref()
                .is_some_and(|r| same_filesystem(&temp_dir, r));
            Ok::<(u64, Option<u64>, bool), dropsite_transfers::TransferError>((
                avail,
                avail_inodes,
                shared_fs,
            ))
        })
        .await
        else {
            send_cancel(
                send,
                transfer_id,
                TransferCancelReason::StorageError,
                setup_timeout,
            )
            .await;
            return TransferState::Cancelled {
                reason: "OutboardSpaceQueryFailed".into(),
            };
        };
        match shared.budgets.try_reserve_outboard_with_space_and_inodes(
            outboard_bytes,
            avail,
            avail_inodes,
            share_fs,
        ) {
            Ok(p) => Some(p),
            Err(_) => {
                send_cancel(
                    send,
                    transfer_id,
                    TransferCancelReason::StorageError,
                    setup_timeout,
                )
                .await;
                return TransferState::Cancelled {
                    reason: "OutboardSpaceLimit".into(),
                };
            }
        }
    } else {
        None
    };

    // P1-01 & P1-07: Re-verify peer trust & cancellation atomically AFTER async free-space I/O.
    let auth_check = {
        let reg = shared.transfer_registry.lock().await;
        reg.check_active_and_trusted(view.local_id, || {
            shared.trust.is_trusted(&peer_id).unwrap_or(false)
        })
    };
    match auth_check {
        Ok(()) => {}
        Err(RegisterError::NotTrusted) => {
            send_cancel(
                send,
                transfer_id,
                TransferCancelReason::TrustRevoked,
                setup_timeout,
            )
            .await;
            return TransferState::Cancelled {
                reason: "TrustRevoked".into(),
            };
        }
        Err(RegisterError::Cancelled(reason)) => {
            send_cancel(send, transfer_id, reason, setup_timeout).await;
            return TransferState::Cancelled {
                reason: format!("{reason:?}"),
            };
        }
        Err(_) => {
            return TransferState::Cancelled {
                reason: "transfer no longer active".into(),
            };
        }
    }

    view.state = TransferState::Preparing;
    let seq = mutate_snapshot(shared, |st| {
        st.active_transfers.insert(view.local_id, view.clone());
    })
    .await;
    let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
        seq,
        local_id: view.local_id,
        transfer_id_hex: view.transfer_id_hex.clone(),
        state: TransferState::Preparing,
    });

    run_sender_streaming(
        shared,
        conn,
        resume_enabled,
        source_path,
        pinned,
        outboard_permit,
        fsm,
        view,
        transfer_id,
        send,
        ctrl_rx,
        cancel_rx,
    )
    .await
}

pub(crate) async fn send_cancel(
    send: &mut IrohSendStream,
    transfer_id: TransferId,
    reason: TransferCancelReason,
    timeout: std::time::Duration,
) {
    let _ = write_cbor_frame_with_timeout(
        send,
        &TransferMessage::Cancel(TransferCancel {
            transfer_id,
            reason,
        }),
        MAX_CONTROL_FRAME_BYTES,
        timeout,
    )
    .await;
    let _ = send.finish();
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(250),
        send.wait_acknowledged(),
    )
    .await;
}

/// Phase 4 sender wait for authoritative `TransferComplete` after payload FIN (`finalize_ack_timeout`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn await_sender_complete(
    shared: &Arc<RuntimeShared>,
    fsm: &mut SenderTransferFsm,
    view: &mut TransferView,
    tid: TransferId,
    send: &mut IrohSendStream,
    ctrl_rx: &mut ControlFrameReader,
    cancel_rx: &mut tokio::sync::watch::Receiver<Option<TransferCancelReason>>,
) -> TransferState {
    let setup_timeout = shared.config.stream_setup_timeout;
    if fsm.on_stream_finished().is_err() {
        return TransferState::Failed {
            reason: "invalid sender finalizing transition".into(),
        };
    }
    view.bytes_transferred = view.total_bytes;
    publish_transfer_state(shared, view, TransferState::Finalizing).await;

    tokio::select! {
        biased;
        Ok(()) = cancel_rx.changed() => {
            let reason = cancel_rx.borrow().unwrap_or(TransferCancelReason::UserCancelled);
            send_cancel(send, tid, reason, setup_timeout).await;
            TransferState::CompletionUncertain {
                reason: format!("local cancel ({reason:?}) after payload FIN; remote state uncertain"),
            }
        }
        res = ctrl_rx.next_frame_with_timeout(shared.config.finalize_ack_timeout) => {
            match res {
                Ok(TransferMessage::Complete(c)) => match fsm.on_complete(&c) {
                    Ok(durability) => {
                        view.durability = Some(durability);
                        TransferState::Completed { final_name: view.file_name.clone(), durability }
                    }
                    Err(e) => {
                        send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "invalid TransferComplete", setup_timeout).await;
                        TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                    }
                },
                Ok(m) => handle_unexpected_or_terminal_sender_msg(fsm, &m, send, tid, setup_timeout, "Finalizing").await,
                Err(CoreError::Protocol(e)) => {
                    send_protocol_error(send, Some(tid), ErrorCode::ProtocolViolation, "malformed frame awaiting Complete", setup_timeout).await;
                    TransferState::Failed { reason: format!("ProtocolViolation: {e}") }
                }
                Err(e) => TransferState::CompletionUncertain {
                    reason: format!("link closed or timed out after payload FIN before TransferComplete: {e}"),
                },
            }
        }
    }
}

pub(crate) async fn handle_unexpected_or_terminal_sender_msg(
    fsm: &mut SenderTransferFsm,
    msg: &TransferMessage,
    send: &mut IrohSendStream,
    tid: TransferId,
    timeout: std::time::Duration,
    phase: &str,
) -> TransferState {
    if let Err(e) = msg.validate_bounds() {
        send_protocol_error(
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
        TransferMessage::Cancel(c) => match fsm.on_remote_cancel(c) {
            Ok(()) => TransferState::Cancelled {
                reason: format!("{:?}", c.reason),
            },
            Err(e) => {
                send_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid cancel frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        TransferMessage::Error(err) => match fsm.on_remote_error(err) {
            Ok(()) => TransferState::Failed {
                reason: format!("{:?}: {}", err.code, err.detail),
            },
            Err(e) => {
                send_protocol_error(
                    send,
                    Some(tid),
                    ErrorCode::ProtocolViolation,
                    "invalid error frame",
                    timeout,
                )
                .await;
                TransferState::Failed {
                    reason: format!("ProtocolViolation: {e}"),
                }
            }
        },
        _ => {
            send_protocol_error(
                send,
                Some(tid),
                ErrorCode::InvalidStateTransition,
                "unexpected sender control frame",
                timeout,
            )
            .await;
            TransferState::Failed {
                reason: format!("ProtocolViolation: unexpected frame in {phase}"),
            }
        }
    }
}
