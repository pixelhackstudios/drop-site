use std::collections::BTreeMap;
use std::sync::Arc;

use dropsite_identity::{LocalIdentity, TrustStore};
use dropsite_transport::{ConnectionTicket, DiscoveryEvent, IrohEndpoint, LanTransportConfig};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};

use crate::CoreError;
use crate::pairing::PairingRateLimiter;
use crate::session::{handle_incoming_connection, initiate_pairing, run_trusted_ping};
use crate::state::{CommandResult, CoreCommand, CoreEvent, CoreSnapshot, PairingState};

pub(crate) struct RuntimeShared {
    pub identity: LocalIdentity,
    pub trust: Arc<dyn TrustStore>,
    pub endpoint: IrohEndpoint,
    pub snapshot_tx: watch::Sender<CoreSnapshot>,
    pub event_tx: broadcast::Sender<CoreEvent>,
    pub rate_limiter: Mutex<PairingRateLimiter>,
    pub pending_decisions: Mutex<BTreeMap<String, oneshot::Sender<bool>>>,
    pub state_lock: Mutex<CoreSnapshot>,
}

/// Cloneable handle consumed identically by `apps/cli` and future `apps/desktop`.
#[derive(Clone)]
pub struct CoreHandle {
    shared: Arc<RuntimeShared>,
    cmd_tx: mpsc::Sender<(u64, CoreCommand, oneshot::Sender<CommandResult>)>,
}

impl CoreHandle {
    pub fn snapshot(&self) -> CoreSnapshot {
        self.shared.snapshot_tx.borrow().clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.shared.event_tx.subscribe()
    }

    pub async fn send(&self, command_id: u64, cmd: CoreCommand) -> CommandResult {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send((command_id, cmd, tx)).await.is_err() {
            return CommandResult {
                command_id,
                accepted: false,
                message: "core runtime shut down".into(),
            };
        }
        rx.await.unwrap_or(CommandResult {
            command_id,
            accepted: false,
            message: "core command channel dropped".into(),
        })
    }

    pub async fn shutdown(&self) {
        let _ = self.send(0, CoreCommand::Shutdown).await;
        self.shared.endpoint.close().await;
    }
}

pub async fn start_core(
    identity: LocalIdentity,
    trust: Arc<dyn TrustStore>,
    transport_cfg: LanTransportConfig,
) -> Result<CoreHandle, CoreError> {
    let endpoint = IrohEndpoint::bind(transport_cfg).await?;
    let ticket_str = endpoint.connection_ticket()?.encode_string()?;
    let trusted_devices = trust.list_trusted()?;
    let initial = CoreSnapshot {
        seq: 1,
        user_id: identity.user_id(),
        device_id: identity.device_id(),
        device_label: identity.certificate().device_label.clone(),
        connection_ticket: ticket_str,
        discovered_peers: BTreeMap::new(),
        trusted_devices,
        pending_pairings: BTreeMap::new(),
    };

    let (snapshot_tx, _) = watch::channel(initial.clone());
    let (event_tx, _) = broadcast::channel(128);
    let shared = Arc::new(RuntimeShared {
        identity,
        trust,
        endpoint,
        snapshot_tx,
        event_tx,
        rate_limiter: Mutex::new(PairingRateLimiter::default()),
        pending_decisions: Mutex::new(BTreeMap::new()),
        state_lock: Mutex::new(initial),
    });

    let accept_shared = shared.clone();
    tokio::spawn(async move {
        while let Some(res) = accept_shared.endpoint.accept().await {
            if let Ok(conn) = res {
                let s = accept_shared.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_incoming_connection(s, conn).await {
                        tracing::warn!(error = %e, "incoming connection terminated");
                    }
                });
            }
        }
    });

    if let Some(mut disc_rx) = shared.endpoint.subscribe_discovery().await {
        let disc_shared = shared.clone();
        tokio::spawn(async move {
            while let Some(ev) = disc_rx.recv().await {
                match ev {
                    DiscoveryEvent::Discovered(ann) => {
                        let p = ann.principal;
                        let seq = mutate_snapshot(&disc_shared, |st| {
                            st.discovered_peers.insert(p, ann);
                        })
                        .await;
                        let _ = disc_shared
                            .event_tx
                            .send(CoreEvent::PeerDiscovered { seq, principal: p });
                    }
                    DiscoveryEvent::Expired(p) => {
                        let seq = mutate_snapshot(&disc_shared, |st| {
                            st.discovered_peers.remove(&p);
                        })
                        .await;
                        let _ = disc_shared
                            .event_tx
                            .send(CoreEvent::PeerExpired { seq, principal: p });
                    }
                }
            }
        });
    }

    let (cmd_tx, mut cmd_rx) =
        mpsc::channel::<(u64, CoreCommand, oneshot::Sender<CommandResult>)>(64);
    let cmd_shared = shared.clone();
    tokio::spawn(async move {
        while let Some((id, cmd, reply)) = cmd_rx.recv().await {
            let is_shutdown = matches!(cmd, CoreCommand::Shutdown);
            let res = handle_command(cmd_shared.clone(), id, cmd).await;
            let _ = reply.send(res);
            if is_shutdown {
                break;
            }
        }
    });

    Ok(CoreHandle { shared, cmd_tx })
}

pub(crate) async fn mutate_snapshot(
    shared: &Arc<RuntimeShared>,
    f: impl FnOnce(&mut CoreSnapshot),
) -> u64 {
    let mut st = shared.state_lock.lock().await;
    f(&mut st);
    st.seq += 1;
    let seq = st.seq;
    shared.snapshot_tx.send_replace(st.clone());
    let _ = shared.event_tx.send(CoreEvent::SnapshotUpdated { seq });
    seq
}

async fn handle_command(shared: Arc<RuntimeShared>, id: u64, cmd: CoreCommand) -> CommandResult {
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
