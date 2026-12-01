//! Trust behavior at Core resume authorization points (acceptance items D and E).
//!
//! `SlowTrust` delegates to the persistent store. It can block the calling
//! thread on the next armed generation lookup, which models another process
//! holding the profile trust lock or a slow directory sync at the exact
//! authorization call. It can also revoke and re-pair the peer through the
//! store, as another process sharing the profile would, on the first trust
//! read after a transfer reaches `Finalizing`.

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dropsite_identity::{
    DeviceId, FileTrustStore, IdentityError, TrustGeneration, TrustStore, TrustedDeviceRecord,
};

use tokio::sync::watch;

use crate::resume_integration_test::{config, interrupt};
use crate::{CoreSnapshot, TransferState};

pub(crate) struct SlowTrust {
    inner: FileTrustStore,
    generation_delay_ms: AtomicU64,
    delayed: AtomicBool,
    repair_at_finalizing: OnceLock<watch::Receiver<CoreSnapshot>>,
    repaired: AtomicBool,
}

impl SlowTrust {
    pub(crate) fn open(path: &std::path::Path) -> Self {
        Self {
            inner: FileTrustStore::open(path).unwrap(),
            generation_delay_ms: AtomicU64::new(0),
            delayed: AtomicBool::new(false),
            repair_at_finalizing: OnceLock::new(),
            repaired: AtomicBool::new(false),
        }
    }

    pub(crate) fn repair_at_finalizing(&self, snapshots: watch::Receiver<CoreSnapshot>) {
        assert!(self.repair_at_finalizing.set(snapshots).is_ok());
    }

    pub(crate) fn was_repaired(&self) -> bool {
        self.repaired.load(Ordering::SeqCst)
    }

    /// Revoke and re-pair `peer` once, as another process would, when a
    /// transfer has reached the publication boundary.
    fn maybe_repair(&self, peer: &DeviceId) {
        let Some(snapshots) = self.repair_at_finalizing.get() else {
            return;
        };
        let finalizing = snapshots
            .borrow()
            .active_transfers
            .values()
            .any(|view| matches!(view.state, TransferState::Finalizing));
        if !finalizing || self.repaired.swap(true, Ordering::SeqCst) {
            return;
        }
        let record = self.inner.get(peer).unwrap().expect("peer trusted");
        let before = self.inner.trust_generation(peer).unwrap();
        assert!(self.inner.revoke_device(peer).unwrap());
        self.inner.trust_device(record).unwrap();
        assert!(self.inner.is_trusted(peer).unwrap());
        assert_ne!(self.inner.trust_generation(peer).unwrap(), before);
    }

    pub(crate) fn delay_next_generation(&self, delay: Duration) {
        self.generation_delay_ms
            .store(delay.as_millis() as u64, Ordering::SeqCst);
    }

    pub(crate) fn was_delayed(&self) -> bool {
        self.delayed.load(Ordering::SeqCst)
    }
}

impl TrustStore for SlowTrust {
    fn is_trusted(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        self.maybe_repair(device_id);
        self.inner.is_trusted(device_id)
    }
    fn get(&self, device_id: &DeviceId) -> Result<Option<TrustedDeviceRecord>, IdentityError> {
        self.inner.get(device_id)
    }
    fn trust_generation(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<TrustGeneration>, IdentityError> {
        self.maybe_repair(device_id);
        let delay = self.generation_delay_ms.swap(0, Ordering::SeqCst);
        if delay > 0 {
            self.delayed.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(delay));
        }
        self.inner.trust_generation(device_id)
    }
    fn trust_device(&self, record: TrustedDeviceRecord) -> Result<(), IdentityError> {
        self.inner.trust_device(record)
    }
    fn revoke_device(&self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        self.inner.revoke_device(device_id)
    }
    fn list_trusted(&self) -> Result<Vec<TrustedDeviceRecord>, IdentityError> {
        self.inner.list_trusted()
    }
    fn commit_if_trusted(
        &self,
        device_id: &DeviceId,
        required: Option<TrustGeneration>,
        commit: &mut dyn FnMut(),
    ) -> Result<bool, IdentityError> {
        self.inner.commit_if_trusted(device_id, required, commit)
    }
}

#[derive(Debug, Default)]
struct Responsiveness {
    registry_max_wait: Duration,
    tick_max_lateness: Duration,
    samples: u64,
}

/// Probe registry availability and timer lateness until `stop` is set.
async fn probe(shared: Arc<crate::engine::RuntimeShared>, stop: Arc<AtomicBool>) -> Responsiveness {
    let mut result = Responsiveness::default();
    while !stop.load(Ordering::SeqCst) {
        let started = Instant::now();
        drop(shared.transfer_registry.lock().await);
        result.registry_max_wait = result.registry_max_wait.max(started.elapsed());
        let started = Instant::now();
        tokio::time::sleep(Duration::from_millis(2)).await;
        let late = started.elapsed().saturating_sub(Duration::from_millis(2));
        result.tick_max_lateness = result.tick_max_lateness.max(late);
        result.samples += 1;
    }
    result
}

/// A blocked trust lookup during retry admission must not hold the transfer
/// registry or a runtime worker for the duration of the storage stall.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_trust_lookup_during_retry_admission_keeps_registry_available() {
    const STALL: Duration = Duration::from_millis(600);
    let interrupted = interrupt(false).await;
    let slow = Arc::new(SlowTrust::open(&interrupted.bob.path().join("trust.cbor")));
    let receiver_config = config(interrupted.bob.path());
    let (sender, receiver) = interrupted
        .restart_with(slow.clone(), receiver_config)
        .await;
    // `start_core` completed the startup sweep, which also reads trust.
    let stop = Arc::new(AtomicBool::new(false));
    let probe = tokio::spawn(probe(receiver.shared_for_test(), stop.clone()));
    slow.delay_next_generation(STALL);
    let started = Instant::now();
    let state = sender
        .retry_file(
            &receiver.snapshot().connection_ticket,
            interrupted.record.commitment.id,
        )
        .await
        .unwrap();
    let retry_elapsed = started.elapsed();
    stop.store(true, Ordering::SeqCst);
    let measured = probe.await.unwrap();
    eprintln!(
        "trust-stall-ms={} retry-ms={} registry-max-wait-ms={} tick-max-lateness-ms={} samples={}",
        STALL.as_millis(),
        retry_elapsed.as_millis(),
        measured.registry_max_wait.as_millis(),
        measured.tick_max_lateness.as_millis(),
        measured.samples,
    );
    assert!(slow.was_delayed(), "the stall was not exercised");
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    assert!(retry_elapsed >= STALL);
    // Registry availability must be independent of the injected storage stall.
    assert!(
        measured.registry_max_wait < STALL / 6,
        "registry held during trust stall: {measured:?}"
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// Another process revokes and re-pairs the sender after the retry passes its
/// pre-finalization checks. The re-paired device is trusted under a new grant,
/// so the obsolete resume commitment must not authorize publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repairing_at_publication_cannot_authorize_obsolete_resume_generation() {
    let interrupted = interrupt(false).await;
    let slow = Arc::new(SlowTrust::open(&interrupted.bob.path().join("trust.cbor")));
    let mut receiver_config = config(interrupted.bob.path());
    // Keep the periodic observer out of the publication window so the
    // finalizer's own authorization is the only check exercised.
    receiver_config.trust_observation_interval = Duration::from_secs(3600);
    let (sender, receiver) = interrupted
        .restart_with(slow.clone(), receiver_config)
        .await;
    slow.repair_at_finalizing(receiver.shared_for_test().snapshot_tx.subscribe());
    let state = sender
        .retry_file(
            &receiver.snapshot().connection_ticket,
            interrupted.record.commitment.id,
        )
        .await;
    assert!(slow.was_repaired(), "publication boundary was not reached");
    assert!(
        !matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    let terminal = crate::resume_integration_test::until("receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert!(
        matches!(terminal.view.state, TransferState::Cancelled { .. }),
        "{:?}",
        terminal.view.state
    );
    assert!(!interrupted.bob.path().join("receive/payload.bin").exists());
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// Another process sharing the receiver's profile revokes and re-pairs the
/// sender while a resumable offer awaits consent. Consent was requested under
/// the earlier grant, so accepting it must not commit resume state to the new
/// grant or publish the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repairing_before_consent_cannot_commit_resume_to_new_generation() {
    use crate::resume_integration_test::{trust, until};
    use crate::{CoreCommand, start_core_with_config};
    use dropsite_identity::LocalIdentity;

    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let alice_id = LocalIdentity::generate("alice").unwrap();
    let bob_id = LocalIdentity::generate("bob").unwrap();
    let alice_trust = trust(alice.path(), &bob_id);
    let bob_trust = trust(bob.path(), &alice_id);
    let alice_device = alice_id.device_id();
    let sender = start_core_with_config(alice_id, alice_trust, config(alice.path()))
        .await
        .unwrap();
    let receiver = start_core_with_config(bob_id, bob_trust.clone(), config(bob.path()))
        .await
        .unwrap();
    let source_path = alice.path().join("payload.bin");
    std::fs::write(&source_path, vec![7u8; 1024 * 1024]).unwrap();
    let sent = sender
        .send(
            1,
            CoreCommand::SendFile {
                ticket: receiver.snapshot().connection_ticket,
                source_path,
            },
        )
        .await;
    assert!(sent.accepted, "{sent:?}");
    let offered = until("offer", || {
        receiver
            .snapshot()
            .pending_transfer_offers
            .keys()
            .next()
            .copied()
    })
    .await;
    let other_process = FileTrustStore::open(bob.path().join("trust.cbor")).unwrap();
    let record = other_process.get(&alice_device).unwrap().unwrap();
    let before = other_process.trust_generation(&alice_device).unwrap();
    assert!(other_process.revoke_device(&alice_device).unwrap());
    other_process.trust_device(record).unwrap();
    assert_ne!(
        other_process.trust_generation(&alice_device).unwrap(),
        before
    );
    receiver
        .send(
            2,
            CoreCommand::RespondToTransferOffer {
                local_id: offered,
                accept: true,
            },
        )
        .await;
    let terminal = until("receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert!(
        matches!(terminal.view.state, TransferState::Cancelled { .. }),
        "{:?}",
        terminal.view.state
    );
    assert!(!bob.path().join("receive/payload.bin").exists());
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// Local revocation issued while retry admission is blocked in a trust read.
/// Revocation waits on the trust gate, then cancels the admitted attempt, and
/// the retained stage is released because revocation ends eligibility.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_revocation_during_retry_activation_ends_eligibility() {
    const STALL: Duration = Duration::from_millis(400);
    let interrupted = interrupt(false).await;
    let slow = Arc::new(SlowTrust::open(&interrupted.bob.path().join("trust.cbor")));
    let receiver_config = config(interrupted.bob.path());
    let (sender, receiver) = interrupted
        .restart_with(slow.clone(), receiver_config)
        .await;
    slow.delay_next_generation(STALL);
    let ticket = receiver.snapshot().connection_ticket;
    let id = interrupted.record.commitment.id;
    let retry = tokio::spawn({
        let sender_shared = sender.shared_for_test();
        async move {
            let ticket = dropsite_transport::ConnectionTicket::decode_string(&ticket).unwrap();
            crate::resume_retry_send::send_retry(sender_shared, ticket, id).await
        }
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !slow.was_delayed() {
        assert!(Instant::now() < deadline, "admission never read trust");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let revoked = receiver
        .send(
            9,
            crate::CoreCommand::RevokeTrust {
                device_id: interrupted.record.commitment.sender,
            },
        )
        .await;
    assert!(revoked.accepted, "{revoked:?}");
    let state = retry.await.unwrap();
    assert!(
        !matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    crate::resume_integration_test::until("receiver released", || {
        (receiver.budget_snapshot().reserved_staging_bytes == 0).then_some(())
    })
    .await;
    crate::resume_lifecycle::sweep_once(&receiver.shared_for_test()).await;
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert!(!interrupted.bob.path().join("receive/payload.bin").exists());
    sender.shutdown().await;
    receiver.shutdown().await;
}

/// An externally revoked grant must cancel a registered folder retry even
/// while it is stalled and no further protocol boundary is reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn externally_revoked_stalled_folder_retry_is_cancelled() {
    use crate::resume_integration_test::trust;
    use crate::transfer_state::{TransferKind, WireTransferKey};
    use dropsite_identity::LocalIdentity;
    use dropsite_protocol::{TransferCancelReason, TransferId};

    let profile = tempfile::tempdir().unwrap();
    let local = LocalIdentity::generate("local").unwrap();
    let peer = LocalIdentity::generate("peer").unwrap();
    let peer_id = peer.device_id();
    let store = trust(profile.path(), &peer);
    let generation = store.trust_generation(&peer_id).unwrap().unwrap();
    let core = crate::start_core_with_config(local, store, config(profile.path()))
        .await
        .unwrap();
    let shared = core.shared_for_test();
    let mut cancel = {
        let mut registry = shared.transfer_registry.lock().await;
        let cancel = registry
            .register_inbound_if_trusted(
                WireTransferKey {
                    peer_device_id: peer_id,
                    session_h_id: [1; 32],
                    transfer_id: TransferId([2; 16]),
                },
                TransferKind::Folder,
                123,
                None,
                || true,
            )
            .unwrap();
        registry.bind_resume_generation(123, generation);
        cancel
    };
    let external = FileTrustStore::open(profile.path().join("trust.cbor")).unwrap();
    let grant = external.get(&peer_id).unwrap().unwrap();
    assert!(external.revoke_device(&peer_id).unwrap());
    external.trust_device(grant).unwrap();
    assert_ne!(
        external.trust_generation(&peer_id).unwrap(),
        Some(generation)
    );
    let observed = tokio::time::timeout(Duration::from_secs(2), cancel.changed()).await;
    shared.transfer_registry.lock().await.unregister(123);
    core.shutdown().await;
    observed
        .expect("folder trust revocation was not observed")
        .unwrap();
    assert_eq!(*cancel.borrow(), Some(TransferCancelReason::TrustRevoked));
}
