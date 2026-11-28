use std::sync::Arc;

use dropsite_identity::DeviceId;
use dropsite_protocol::{TransferCancelReason, TransferId};
use dropsite_transport::ConnectionTicket;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::control::run_trusted_ping;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::folder_outbound_cmd::handle_send_folder_command;
use crate::session::initiate_pairing;
use crate::state::{CommandResult, CoreCommand, CoreEvent, PairingState};
use crate::transfer_outbound::{
    allocate_local_transfer_id, pin_source_for_send, run_outbound_transfer,
};
use crate::transfer_state::{TransferDirection, TransferKind, TransferState, TransferView};

pub(crate) async fn handle_command(
    shared: Arc<RuntimeShared>,
    id: u64,
    cmd: CoreCommand,
) -> CommandResult {
    match cmd {
        CoreCommand::Shutdown => CommandResult {
            command_id: id,
            accepted: true,
            message: "shutting down".into(),
        },
        CoreCommand::RetryTransfer { id_hex, ticket } => {
            crate::resume_commands::handle_retry(shared, id, id_hex, ticket).await
        }
        CoreCommand::DiscardResumable { id_hex } => {
            crate::resume_commands::handle_discard(shared, id, id_hex).await
        }
        CoreCommand::RevokeTrust { device_id } => {
            // P1-01: Hold the trust gate exclusively across BOTH trust store revocation AND the
            // peer transfer sweep. Every registry authorization reads trust under the shared gate,
            // so no concurrent transfer can register with stale trust. Storage I/O stays off the
            // async workers and does not hold the transfer registry.
            let (revoke_res, cancelled) = {
                let _exclusive = shared.trust_gate.exclusive().await;
                let res = shared
                    .trust_blocking(move |trust| trust.revoke_device(&device_id))
                    .await;
                let cancelled = shared
                    .transfer_registry
                    .lock()
                    .await
                    .revoke_peer(&device_id);
                (res, cancelled)
            };
            crate::resume_lifecycle::sweep_once(&shared).await;
            match revoke_res {
                Ok(removed) => {
                    if let Ok(list) = shared.trust_blocking(|trust| trust.list_trusted()).await {
                        let seq = mutate_snapshot(&shared, |st| st.trusted_devices = list).await;
                        let _ = shared.event_tx.send(CoreEvent::TrustChanged { seq });
                    }
                    CommandResult {
                        command_id: id,
                        accepted: removed,
                        message: if removed {
                            format!("revoked (terminated {cancelled} active/pending transfers)")
                        } else {
                            "device not trusted".into()
                        },
                    }
                }
                Err(e) => CommandResult {
                    command_id: id,
                    accepted: false,
                    message: e.to_string(),
                },
            }
        }
        CoreCommand::RespondToPairing {
            session_id_hex,
            accept,
        } => {
            let sender = shared
                .pending_decisions
                .lock()
                .await
                .remove(&session_id_hex);
            match sender {
                Some(tx) => {
                    if accept {
                        mutate_snapshot(&shared, |st| {
                            if let Some(p) = st.pending_pairings.get_mut(&session_id_hex) {
                                p.state = PairingState::LocalConfirmedAwaitingPeer;
                            }
                        })
                        .await;
                    }
                    let _ = tx.send(accept);
                    CommandResult {
                        command_id: id,
                        accepted: true,
                        message: "pairing decision delivered".into(),
                    }
                }
                None => CommandResult {
                    command_id: id,
                    accepted: false,
                    message: "no pending pairing with that session_id".into(),
                },
            }
        }
        CoreCommand::PairWithTicket { ticket } => match ConnectionTicket::decode_string(&ticket) {
            Ok(t) => {
                let s = shared.clone();
                tokio::spawn(async move {
                    if let Err(e) = initiate_pairing(s, t).await {
                        tracing::warn!(error = %e, "outbound pairing failed");
                    }
                });
                CommandResult {
                    command_id: id,
                    accepted: true,
                    message: "pairing started".into(),
                }
            }
            Err(e) => CommandResult {
                command_id: id,
                accepted: false,
                message: e.to_string(),
            },
        },
        CoreCommand::PairWithDiscovered { principal } => {
            let ann = shared
                .state_lock
                .lock()
                .await
                .discovered_peers
                .get(&principal)
                .cloned();
            match ann {
                Some(a) => {
                    let t = ConnectionTicket {
                        version: 1,
                        principal: a.principal,
                        direct_addrs: a.direct_addrs,
                    };
                    let s = shared.clone();
                    tokio::spawn(async move {
                        let _ = initiate_pairing(s, t).await;
                    });
                    CommandResult {
                        command_id: id,
                        accepted: true,
                        message: "pairing started".into(),
                    }
                }
                None => CommandResult {
                    command_id: id,
                    accepted: false,
                    message: "peer not in discovery table".into(),
                },
            }
        }
        CoreCommand::PingTrustedPeer {
            ticket,
            seq: ping_seq,
        } => match ConnectionTicket::decode_string(&ticket) {
            Ok(t) => match run_trusted_ping(&shared, &t, ping_seq).await {
                Ok(msg) => CommandResult {
                    command_id: id,
                    accepted: true,
                    message: msg,
                },
                Err(e) => CommandResult {
                    command_id: id,
                    accepted: false,
                    message: e.to_string(),
                },
            },
            Err(e) => CommandResult {
                command_id: id,
                accepted: false,
                message: e.to_string(),
            },
        },
        CoreCommand::SendFile {
            ticket,
            source_path,
        } => {
            if !shared.config.advertise_single_file_transfer {
                return CommandResult {
                    command_id: id,
                    accepted: false,
                    message: "single-file transfer capability is disabled in CoreConfig".into(),
                };
            }
            let t = match ConnectionTicket::decode_string(&ticket) {
                Ok(t) => t,
                Err(e) => {
                    return CommandResult {
                        command_id: id,
                        accepted: false,
                        message: e.to_string(),
                    };
                }
            };
            let prep_permit = match shared.budgets.try_acquire_outbound_preparation() {
                Ok(p) => p,
                Err(e) => {
                    return CommandResult {
                        command_id: id,
                        accepted: false,
                        message: e.to_string(),
                    };
                }
            };
            // Pin source handle off async worker threads BEFORE dialing (INV-FS-05, P2).
            let s_pin = shared.clone();
            let path_pin = source_path.clone();
            let pin_res =
                tokio::task::spawn_blocking(move || pin_source_for_send(&s_pin, &path_pin)).await;
            let (pinned, outboard_bytes) = match pin_res {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    return CommandResult {
                        command_id: id,
                        accepted: false,
                        message: e.to_string(),
                    };
                }
                Err(e) => {
                    return CommandResult {
                        command_id: id,
                        accepted: false,
                        message: format!("source pin worker failed: {e}"),
                    };
                }
            };
            // P1-05: Immediately establish Core-owned local_id, snapshot visibility, and
            // cancellation ownership BEFORE spawning network setup or returning CommandResult.
            let local_id = allocate_local_transfer_id(&shared);
            let mut tid_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut tid_bytes);
            let transfer_id = TransferId(tid_bytes);
            let tid_hex = transfer_id.to_hex();
            let view = TransferView {
                local_id,
                transfer_id_hex: tid_hex.clone(),
                kind: TransferKind::SingleFile,
                direction: TransferDirection::Outbound,
                peer_device_id: DeviceId::from_ed25519_bytes([0u8; 32]),
                peer_label: String::new(),
                file_name: pinned.file_name().as_str().to_owned(),
                total_bytes: pinned.total_bytes(),
                file_count: None,
                dir_count: None,
                manifest_bytes: None,
                manifest_bytes_transferred: 0,
                dirs_staged: 0,
                prep_entry_index: None,
                bytes_prepared: 0,
                bytes_transferred: 0,
                resume_payload_bytes: None,
                resume_stream_bytes: None,
                resume_id_hex: None,
                resume_fallback: None,
                entries_audited: 0,
                dirs_synced: 0,
                state: TransferState::Offered,
                bao_root_hex: None,
                durability: None,
            };
            let cancel_rx = shared
                .transfer_registry
                .lock()
                .await
                .register_outbound_early(local_id, TransferKind::SingleFile);
            let seq = mutate_snapshot(&shared, |st| {
                st.active_transfers.insert(local_id, view.clone());
            })
            .await;
            let _ = shared.event_tx.send(CoreEvent::TransferStateChanged {
                seq,
                local_id,
                transfer_id_hex: tid_hex,
                state: TransferState::Offered,
            });

            let s = shared.clone();
            tokio::spawn(async move {
                run_outbound_transfer(
                    s,
                    t,
                    source_path,
                    pinned,
                    outboard_bytes,
                    transfer_id,
                    view,
                    prep_permit,
                    cancel_rx,
                )
                .await;
            });
            CommandResult {
                command_id: id,
                accepted: true,
                message: format!("transfer {local_id} started"),
            }
        }
        CoreCommand::SendFolder {
            ticket,
            source_path,
        } => handle_send_folder_command(shared, id, ticket, source_path).await,
        CoreCommand::RespondToTransferOffer { local_id, accept } => {
            let ok = shared
                .transfer_registry
                .lock()
                .await
                .deliver_consent(local_id, accept);
            CommandResult {
                command_id: id,
                accepted: ok,
                message: if ok {
                    "transfer consent delivered".into()
                } else {
                    "no pending transfer offer with that local_id".into()
                },
            }
        }
        CoreCommand::CancelTransfer { local_id } => {
            let ok = shared
                .transfer_registry
                .lock()
                .await
                .cancel_local(local_id, TransferCancelReason::UserCancelled);
            CommandResult {
                command_id: id,
                accepted: ok,
                message: if ok {
                    "transfer cancellation signaled".into()
                } else {
                    "no active or pending transfer with that local_id".into()
                },
            }
        }
    }
}
