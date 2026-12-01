use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use dropsite_identity::{LocalIdentity, TrustStore};
use dropsite_transfers::{
    BudgetSnapshot, ConfinedReceiveRoot, FreeSpaceProvider, OsFreeSpaceProvider, RecoveryOutcome,
    RecoveryReport, ResourceBudgetManager, RetainedFolderResumeClaim, RetainedResumeClaim,
    STAGING_DIR_NAME,
};
use dropsite_transport::{DiscoveryEvent, IrohEndpoint, LanTransportConfig};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};

use crate::CoreError;
use crate::commands::handle_command;
use crate::pairing::PairingRateLimiter;
use crate::session::handle_incoming_connection;
use crate::state::{CommandResult, CoreCommand, CoreEvent, CoreSnapshot, StartupRecoveryItem};
use crate::transfer_registry::TransferRegistry;

pub use crate::config::{
    CoreConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_FINALIZE_ACK_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_STREAM_SETUP_TIMEOUT, DEFAULT_TRANSFER_CONSENT_TIMEOUT, DEFAULT_TRANSFER_IDLE_TIMEOUT,
    DEFAULT_TRANSFER_OFFER_TIMEOUT,
};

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
    pub trust_gate: crate::trust_gate::TrustGate,
    pub receive_root: Mutex<Option<Arc<ConfinedReceiveRoot>>>,
    pub retained_resumes: Mutex<BTreeMap<String, RetainedResumeClaim>>,
    pub retained_folder_resumes: Mutex<BTreeMap<String, RetainedFolderResumeClaim>>,
    pub failed_discards: Mutex<Vec<dropsite_transfers::DiscardFailure>>,
    /// Sender resume IDs with an attempt in flight; duplicate requests coalesce.
    pub sender_retries: std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>,
    pub next_transfer_local_id: AtomicU64,
    pub state_lock: Mutex<CoreSnapshot>,
}

impl RuntimeShared {
    /// Return the process-shared pinned `ConfinedReceiveRoot` for this Core instance, opening it
    /// lazily on first post-consent transfer or recovery so a single `EmergencyCleanupAllowance`
    /// and persistent handle pair govern all concurrent operations (`P1-02`).
    pub(crate) async fn get_or_open_receive_root(
        &self,
    ) -> Result<Option<Arc<ConfinedReceiveRoot>>, CoreError> {
        let Some(dir) = self.config.receive_dir.clone() else {
            return Ok(None);
        };
        let mut guard = self.receive_root.lock().await;
        if let Some(root) = guard.as_ref() {
            return Ok(Some(root.clone()));
        }
        let opened = tokio::task::spawn_blocking(move || ConfinedReceiveRoot::open(&dir))
            .await
            .map_err(|e| {
                CoreError::Transfer(dropsite_transfers::TransferError::Io(format!(
                    "open receive root worker panicked: {e}"
                )))
            })??;
        let arc = Arc::new(opened);
        *guard = Some(arc.clone());
        Ok(Some(arc))
    }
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
    pub async fn active_pairing_count(&self) -> usize {
        self.shared.rate_limiter.lock().await.active_count()
    }
    pub fn budget_snapshot(&self) -> BudgetSnapshot {
        self.shared.budgets.snapshot()
    }
    /// Retry a locally persisted sender commitment on a fresh authenticated session.
    pub async fn retry_file(
        &self,
        ticket: &str,
        id: dropsite_protocol::file_resume::FileResumeId,
    ) -> Result<crate::TransferState, CoreError> {
        let ticket = dropsite_transport::ConnectionTicket::decode_string(ticket)?;
        crate::resume_retry_send::send_retry(self.shared.clone(), ticket, id).await
    }

    pub async fn retained_resume_count(&self) -> usize {
        self.shared.retained_resumes.lock().await.len()
    }
    pub fn peak_manifest_memory_bytes(&self) -> usize {
        self.shared.budgets.peak_manifest_memory_bytes()
    }

    #[doc(hidden)]
    pub async fn receive_root_cleanup_stats(&self) -> Option<(usize, usize)> {
        self.shared
            .receive_root
            .lock()
            .await
            .as_ref()
            .map(|r| (r.active_cleanup_handles(), r.peak_cleanup_handles()))
    }

    pub async fn recover_receive_dir(&self) -> Result<RecoveryReport, CoreError> {
        let existing = self.shared.receive_root.lock().await.clone();
        let root_opt = if existing.is_some() {
            existing
        } else if self
            .shared
            .config
            .receive_dir
            .as_deref()
            .is_some_and(|d| d.join(STAGING_DIR_NAME).is_dir())
        {
            self.shared.get_or_open_receive_root().await?
        } else {
            return Ok(RecoveryReport::default());
        };
        let (report, _) = crate::transfer_io::run_startup_recovery(
            self.shared.config.receive_dir.clone(),
            self.shared.budgets.clone(),
            root_opt,
            self.shared.identity.device_id(),
        )
        .await?;
        Ok(report)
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

    #[cfg(test)]
    pub(crate) fn shared_for_test(&self) -> Arc<RuntimeShared> {
        self.shared.clone()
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
    let budgets = ResourceBudgetManager::new(config.transfer_budgets.clone());
    let mut startup_recovery_outcomes = Vec::new();
    let mut startup_recovery_errors = Vec::new();
    let mut initial_receive_root = None;
    let mut retained_resumes = BTreeMap::new();
    let mut retained_folder_resumes = BTreeMap::new();
    let mut failed_discards = Vec::new();
    match crate::transfer_io::run_startup_recovery(
        config.receive_dir.clone(),
        budgets.clone(),
        None,
        identity.device_id(),
    )
    .await
    {
        Ok((report, opened_root)) => {
            initial_receive_root = opened_root;
            for (staging_key, mut outcome) in report.outcomes {
                if outcome == RecoveryOutcome::RetainedSingleFileResume {
                    let root = initial_receive_root
                        .as_ref()
                        .expect("retained stage requires opened receive root")
                        .clone();
                    // A stage that cannot be claimed (for example, owned by another
                    // process sharing the profile) is reported and left untouched.
                    match crate::resume_recovery::claim_on_startup(
                        root,
                        staging_key.clone(),
                        budgets.clone(),
                        trust.clone(),
                        identity.device_id(),
                        &config,
                        &mut retained_resumes,
                    )
                    .await
                    {
                        Ok(crate::resume_recovery::StartupClaim::Retained) => {}
                        Ok(crate::resume_recovery::StartupClaim::Foreign) => {
                            outcome = RecoveryOutcome::PreservedForeignResume;
                        }
                        Ok(crate::resume_recovery::StartupClaim::Discarded(failure)) => {
                            outcome = RecoveryOutcome::DiscardedIneligibleResume;
                            if let Some(failure) = failure {
                                tracing::warn!(staging_key = %staging_key, error = %failure, "resume discard incomplete");
                                startup_recovery_errors.push(format!("{staging_key}: {failure}"));
                                failed_discards.push(failure);
                            }
                        }
                        Err(error) => {
                            tracing::warn!(staging_key = %staging_key, error = %error, "resume stage claim failed");
                            startup_recovery_errors.push(format!("{staging_key}: {error}"));
                        }
                    }
                }
                if outcome == RecoveryOutcome::RetainedFolderResume {
                    let root = initial_receive_root
                        .as_ref()
                        .expect("retained stage requires opened receive root")
                        .clone();
                    match crate::folder_resume_retained::claim_on_startup(
                        root,
                        staging_key.clone(),
                        budgets.clone(),
                        identity.device_id(),
                    )
                    .await
                    {
                        Ok(Some(claim)) => {
                            retained_folder_resumes.insert(staging_key.clone(), claim);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            startup_recovery_errors.push(format!("{staging_key}: {error}"))
                        }
                    }
                }
                match &outcome {
                    RecoveryOutcome::RecoveredIdentityUncertain { final_name, reason } => {
                        tracing::warn!(staging_key = %staging_key, item = %final_name, reason = %reason, "startup recovery identity uncertain");
                    }
                    RecoveryOutcome::RecoveredContentUncertain { final_name, reason } => {
                        tracing::warn!(staging_key = %staging_key, item = %final_name, reason = %reason, "startup recovery content uncertain");
                    }
                    _ => {}
                }
                startup_recovery_outcomes.push(StartupRecoveryItem {
                    staging_key,
                    outcome,
                });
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
        seq: 1,
        user_id: identity.user_id(),
        device_id: identity.device_id(),
        device_label: identity.certificate().device_label.clone(),
        connection_ticket: ticket_str,
        discovered_peers: BTreeMap::new(),
        trusted_devices,
        pending_pairings: BTreeMap::new(),
        pending_transfer_offers: BTreeMap::new(),
        active_transfers: BTreeMap::new(),
        terminal_transfers: VecDeque::new(),
        latest_terminal_seq: 0,
        oldest_retained_terminal_seq: None,
        evicted_terminal_count: 0,
        startup_recovery_outcomes,
        startup_recovery_errors,
        staging_cleanup_errors: VecDeque::new(),
        resumable_transfers: BTreeMap::new(),
    };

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
        trust_gate: Default::default(),
        receive_root: Mutex::new(initial_receive_root),
        retained_resumes: Mutex::new(retained_resumes),
        retained_folder_resumes: Mutex::new(retained_folder_resumes),
        failed_discards: Mutex::new(failed_discards),
        sender_retries: Default::default(),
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

    // Discovery runs until Core shuts down. Closing the endpoint does not end
    // the discovery subscription, so the task needs its own stop signal or it
    // keeps the runtime alive after shutdown.
    let (stop_discovery, mut discovery_shutdown) = oneshot::channel::<()>();
    if let Some(mut disc_rx) = shared.endpoint.subscribe_discovery().await {
        let disc_shared = shared.clone();
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    biased;
                    _ = &mut discovery_shutdown => break,
                    ev = disc_rx.recv() => match ev {
                        Some(ev) => ev,
                        None => break,
                    },
                };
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
    let (stop_trust_observer, trust_observer_shutdown) = oneshot::channel();
    tokio::spawn(crate::transfer_trust::observe(
        shared.clone(),
        trust_observer_shutdown,
    ));
    // Startup reconciliation: release ineligible retained state and publish the
    // resumable projection before the handle is returned.
    crate::resume_lifecycle::sweep_once(&shared).await;
    let (stop_resume_sweeper, resume_sweeper_shutdown) = oneshot::channel();
    tokio::spawn(crate::resume_lifecycle::run_sweeper(
        shared.clone(),
        resume_sweeper_shutdown,
    ));
    let cmd_shared = shared.clone();
    tokio::spawn(async move {
        while let Some((id, cmd, reply)) = cmd_rx.recv().await {
            let is_shutdown = matches!(cmd, CoreCommand::Shutdown);
            if matches!(
                cmd,
                CoreCommand::PingTrustedPeer { .. }
                    | CoreCommand::SendFile { .. }
                    | CoreCommand::SendFolder { .. }
            ) {
                let s = cmd_shared.clone();
                tokio::spawn(async move {
                    let _ = reply.send(handle_command(s, id, cmd).await);
                });
                continue;
            }
            let _ = reply.send(handle_command(cmd_shared.clone(), id, cmd).await);
            if is_shutdown {
                break;
            }
        }
        let _ = stop_trust_observer.send(());
        let _ = stop_resume_sweeper.send(());
        let _ = stop_discovery.send(());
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
