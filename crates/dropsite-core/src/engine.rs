use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::{LocalIdentity, TrustStore};
use dropsite_transport::{DiscoveryEvent, IrohEndpoint, LanTransportConfig};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};

use crate::CoreError;
use crate::commands::handle_command;
use crate::pairing::{PAIRING_TIMEOUT, PairingRateLimiter};
use crate::session::handle_incoming_connection;
use crate::state::{CommandResult, CoreCommand, CoreEvent, CoreSnapshot};

#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub transport: LanTransportConfig,
    pub pairing_timeout: Duration,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            transport: LanTransportConfig::default(),
            pairing_timeout: PAIRING_TIMEOUT,
        }
    }
}

pub(crate) struct RuntimeShared {
    pub identity: LocalIdentity,
    pub trust: Arc<dyn TrustStore>,
    pub endpoint: IrohEndpoint,
    pub pairing_timeout: Duration,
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

    /// Number of currently reserved pairing rate-limiter slots (for lifecycle diagnostics/tests).
    pub async fn active_pairing_count(&self) -> usize {
        self.shared.rate_limiter.lock().await.active_count()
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
    start_core_with_config(
        identity,
        trust,
        CoreConfig {
            transport: transport_cfg,
            pairing_timeout: PAIRING_TIMEOUT,
        },
    )
    .await
}

pub async fn start_core_with_config(
    identity: LocalIdentity,
    trust: Arc<dyn TrustStore>,
    config: CoreConfig,
) -> Result<CoreHandle, CoreError> {
    let endpoint = IrohEndpoint::bind(config.transport).await?;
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
        pairing_timeout: config.pairing_timeout,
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
