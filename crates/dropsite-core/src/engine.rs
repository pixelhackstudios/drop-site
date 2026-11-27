use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use dropsite_identity::{LocalIdentity, TrustStore};
use dropsite_transfers::{
    BudgetSnapshot, FinalizeFaultHooks, FreeSpaceProvider, OsFreeSpaceProvider, RecoveryOutcome,
    RecoveryReport, ResourceBudgetManager, StreamIoFaultHooks, TransferBudgetConfig,
};
use dropsite_transport::{DiscoveryEvent, IrohEndpoint, LanTransportConfig};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};

use crate::CoreError;
use crate::commands::handle_command;
use crate::pairing::{PAIRING_TIMEOUT, PairingRateLimiter};
use crate::session::handle_incoming_connection;
use crate::state::{CommandResult, CoreCommand, CoreEvent, CoreSnapshot, StartupRecoveryItem};
use crate::transfer_registry::TransferRegistry;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_STREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TRANSFER_OFFER_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TRANSFER_CONSENT_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_FINALIZE_ACK_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct CoreConfig {
    pub transport: LanTransportConfig,
    pub pairing_timeout: Duration,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub stream_setup_timeout: Duration,
    pub transfer_offer_timeout: Duration,
    pub transfer_consent_timeout: Duration,
    pub transfer_idle_timeout: Duration,
    pub finalize_ack_timeout: Duration,
    pub receive_dir: Option<PathBuf>,
    pub transfer_budgets: TransferBudgetConfig,
    pub free_space: Option<Arc<dyn FreeSpaceProvider>>,
    pub advertise_single_file_transfer: bool,
    #[doc(hidden)]
    pub finalize_fault_hooks: FinalizeFaultHooks,
    #[doc(hidden)]
    pub stream_io_fault_hooks: StreamIoFaultHooks,
}

impl std::fmt::Debug for CoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreConfig")
            .field("transport", &self.transport)
            .field("pairing_timeout", &self.pairing_timeout)
            .field("receive_dir_configured", &self.receive_dir.is_some())
            .field("transfer_budgets", &self.transfer_budgets)
            .field("advertise_single_file_transfer", &self.advertise_single_file_transfer)
            .finish()
    }
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            transport: LanTransportConfig::default(),
            pairing_timeout: PAIRING_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            stream_setup_timeout: DEFAULT_STREAM_SETUP_TIMEOUT,
            transfer_offer_timeout: DEFAULT_TRANSFER_OFFER_TIMEOUT,
            transfer_consent_timeout: DEFAULT_TRANSFER_CONSENT_TIMEOUT,
            transfer_idle_timeout: DEFAULT_TRANSFER_IDLE_TIMEOUT,
            finalize_ack_timeout: DEFAULT_FINALIZE_ACK_TIMEOUT,
            receive_dir: None,
            transfer_budgets: TransferBudgetConfig::default(),
            free_space: None,
            advertise_single_file_transfer: true,
            finalize_fault_hooks: FinalizeFaultHooks::default(),
            stream_io_fault_hooks: StreamIoFaultHooks::default(),
        }
    }
}

pub(crate) struct RuntimeShared {
    pub identity: LocalIdentity,
    pub trust: Arc<dyn TrustStore>,
    pub endpoint: IrohEndpoint,
    pub config: CoreConfig,
    pub budgets: ResourceBudgetManager,
    pub free_space: Arc<dyn FreeSpaceProvider>,
    pub snapshot_tx: watch::Sender<CoreSnapshot>,
    pub event_tx: broadcast::Sender<CoreEvent>,
    pub rate_limiter: Mutex<PairingRateLimiter>,
    pub pending_decisions: Mutex<BTreeMap<String, oneshot::Sender<bool>>>,
    pub transfer_registry: Mutex<TransferRegistry>,
    pub next_transfer_local_id: AtomicU64,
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

    pub fn budget_snapshot(&self) -> BudgetSnapshot {
        self.shared.budgets.snapshot()
    }

    pub async fn recover_receive_dir(&self) -> Result<RecoveryReport, CoreError> {
        crate::transfer_io::run_startup_recovery(self.shared.config.receive_dir.clone()).await
    }

    pub async fn send(&self, command_id: u64, cmd: CoreCommand) -> CommandResult {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send((command_id, cmd, tx)).await.is_err() {
            return CommandResult { command_id, accepted: false, message: "core runtime shut down".into() };
        }
        rx.await.unwrap_or(CommandResult { command_id, accepted: false, message: "core command channel dropped".into() })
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
            ..CoreConfig::default()
        },
    )
    .await
}

pub async fn start_core_with_config(
    identity: LocalIdentity,
    trust: Arc<dyn TrustStore>,
    config: CoreConfig,
) -> Result<CoreHandle, CoreError> {
    let endpoint = IrohEndpoint::bind(config.transport.clone()).await?;
    let mut startup_recovery_outcomes = Vec::new();
    let mut startup_recovery_errors = Vec::new();
    match crate::transfer_io::run_startup_recovery(config.receive_dir.clone()).await {
        Ok(report) => {
            for (staging_key, outcome) in report.outcomes {
                if let RecoveryOutcome::RecoveredIdentityUncertain { ref final_name, ref reason } = outcome {
                    tracing::warn!(staging_key = %staging_key, file = %final_name, reason = %reason, "startup recovery identity uncertain");
                }
                startup_recovery_outcomes.push(StartupRecoveryItem { staging_key, outcome });
            }
            for (key, err) in report.errors {
                tracing::warn!(staging_key = %key, error = %err, "startup recovery entry failed");
                startup_recovery_errors.push(format!("{key}: {err}"));
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "startup recovery scan failed");
            startup_recovery_errors.push(e.to_string());
        }
    }
    let ticket_str = endpoint.connection_ticket()?.encode_string()?;
    let trusted_devices = trust.list_trusted()?;
    let initial = CoreSnapshot {
        seq: 1, user_id: identity.user_id(), device_id: identity.device_id(),
        device_label: identity.certificate().device_label.clone(), connection_ticket: ticket_str,
        discovered_peers: BTreeMap::new(), trusted_devices, pending_pairings: BTreeMap::new(),
        pending_transfer_offers: BTreeMap::new(), active_transfers: BTreeMap::new(),
        terminal_transfers: VecDeque::new(), latest_terminal_seq: 0,
        oldest_retained_terminal_seq: None, evicted_terminal_count: 0,
        startup_recovery_outcomes, startup_recovery_errors, staging_cleanup_errors: VecDeque::new(),
    };

    let budgets = ResourceBudgetManager::new(config.transfer_budgets.clone());
    let free_space = config
        .free_space
        .clone()
        .unwrap_or_else(|| Arc::new(OsFreeSpaceProvider));
    let (snapshot_tx, _) = watch::channel(initial.clone());
    let (event_tx, _) = broadcast::channel(128);
    let shared = Arc::new(RuntimeShared {
        identity,
        trust,
        endpoint,
        config,
        budgets,
        free_space,
        snapshot_tx,
        event_tx,
        rate_limiter: Mutex::new(PairingRateLimiter::default()),
        pending_decisions: Mutex::new(BTreeMap::new()),
        transfer_registry: Mutex::new(TransferRegistry::default()),
        next_transfer_local_id: AtomicU64::new(1),
        state_lock: Mutex::new(initial),
    });

    // Inbound accept loop acquires a global `ConnectionPermit` BEFORE completing QUIC handshake.
    let accept_shared = shared.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept_shared.endpoint.accept_incoming().await {
            let Ok(conn_permit) = accept_shared.budgets.try_acquire_connection() else {
                tracing::warn!("global max_connections reached; refusing incoming connection");
                incoming.refuse();
                continue;
            };
            let s = accept_shared.clone();
            tokio::spawn(async move {
                let conn = match incoming.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(error = %e, "incoming QUIC handshake failed");
                        return;
                    }
                };
                if let Err(e) = handle_incoming_connection(s, conn, conn_permit).await {
                    tracing::warn!(error = %e, "incoming connection terminated");
                }
            });
        }
    });

    if let Some(mut disc_rx) = shared.endpoint.subscribe_discovery().await {
        let disc_shared = shared.clone();
        tokio::spawn(async move {
            while let Some(ev) = disc_rx.recv().await {
                match ev {
                    DiscoveryEvent::Discovered(ann) => {
                        let p = ann.principal;
                        let seq = mutate_snapshot(&disc_shared, |st| { st.discovered_peers.insert(p, ann); }).await;
                        let _ = disc_shared.event_tx.send(CoreEvent::PeerDiscovered { seq, principal: p });
                    }
                    DiscoveryEvent::Expired(p) => {
                        let seq = mutate_snapshot(&disc_shared, |st| { st.discovered_peers.remove(&p); }).await;
                        let _ = disc_shared.event_tx.send(CoreEvent::PeerExpired { seq, principal: p });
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
            if matches!(cmd, CoreCommand::PingTrustedPeer { .. } | CoreCommand::SendFile { .. }) {
                let s = cmd_shared.clone();
                tokio::spawn(async move { let _ = reply.send(handle_command(s, id, cmd).await); });
                continue;
            }
            let _ = reply.send(handle_command(cmd_shared.clone(), id, cmd).await);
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
