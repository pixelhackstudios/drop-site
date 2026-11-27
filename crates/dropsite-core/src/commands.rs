use std::sync::Arc;

use dropsite_transport::ConnectionTicket;

use crate::control::run_trusted_ping;
use crate::engine::{RuntimeShared, mutate_snapshot};
use crate::session::initiate_pairing;
use crate::state::{CommandResult, CoreCommand, CoreEvent, PairingState};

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
        CoreCommand::RevokeTrust { device_id } => match shared.trust.revoke_device(&device_id) {
            Ok(removed) => {
                if let Ok(list) = shared.trust.list_trusted() {
                    let seq = mutate_snapshot(&shared, |st| st.trusted_devices = list).await;
                    let _ = shared.event_tx.send(CoreEvent::TrustChanged { seq });
                }
                CommandResult {
                    command_id: id,
                    accepted: removed,
                    message: if removed { "revoked".into() } else { "device not trusted".into() },
                }
            }
            Err(e) => CommandResult {
                command_id: id,
                accepted: false,
                message: e.to_string(),
            },
        },
        CoreCommand::RespondToPairing {
            session_id_hex,
            accept,
        } => {
            let sender = shared.pending_decisions.lock().await.remove(&session_id_hex);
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
        CoreCommand::PingTrustedPeer { ticket, seq: ping_seq } => {
            match ConnectionTicket::decode_string(&ticket) {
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
            }
        }
    }
}
