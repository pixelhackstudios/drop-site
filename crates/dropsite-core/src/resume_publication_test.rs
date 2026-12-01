//! Authorization at the publication instant (review finding P1-14).
//!
//! The trust change is made by a separate store instance, as another process
//! sharing the profile would, after the finalizer has passed every earlier
//! authorization and cancellation check and immediately before the atomic
//! rename. The periodic observer is kept out of the window.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dropsite_identity::{FileTrustStore, TrustStore};

use crate::TransferState;
use crate::resume_integration_test::{config, interrupt, until};

async fn trust_change_at_publication_prevents_publishing(repair: bool) {
    let interrupted = interrupt(false).await;
    let trust_path = interrupted.bob.path().join("trust.cbor");
    let peer = interrupted.record.commitment.sender;
    let changed = Arc::new(AtomicBool::new(false));
    let mut receiver_config = config(interrupted.bob.path());
    receiver_config.trust_observation_interval = Duration::from_secs(3600);
    receiver_config.before_publication = Some(Arc::new({
        let changed = changed.clone();
        move || {
            if changed.swap(true, Ordering::SeqCst) {
                return;
            }
            let other_process = FileTrustStore::open(&trust_path).unwrap();
            let record = other_process.get(&peer).unwrap().unwrap();
            assert!(other_process.revoke_device(&peer).unwrap());
            if repair {
                other_process.trust_device(record).unwrap();
            }
        }
    }));
    let receiver_trust =
        Arc::new(FileTrustStore::open(interrupted.bob.path().join("trust.cbor")).unwrap());
    let (sender, receiver) = interrupted
        .restart_with(receiver_trust, receiver_config)
        .await;
    let state = sender
        .retry_file(
            &receiver.snapshot().connection_ticket,
            interrupted.record.commitment.id,
        )
        .await;
    assert!(
        changed.load(Ordering::SeqCst),
        "publication boundary not reached"
    );
    assert!(
        !matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    let terminal = until("receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        terminal.view.state,
        TransferState::Cancelled {
            reason: "TrustRevoked".into()
        }
    );
    assert!(!interrupted.bob.path().join("receive/payload.bin").exists());
    assert!(
        !interrupted
            .bob
            .path()
            .join("receive/.dropsite-staging")
            .join(&interrupted.record.staging_key)
            .exists()
    );
    assert_eq!(receiver.retained_resume_count().await, 0);
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_repairing_at_publication_prevents_publishing() {
    trust_change_at_publication_prevents_publishing(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_revocation_at_publication_prevents_publishing() {
    trust_change_at_publication_prevents_publishing(false).await;
}

/// Delays `commit_if_trusted` before taking the store lock, modelling another
/// process holding the profile trust lock at the publication instant.
pub(crate) struct ContendedLock {
    pub(crate) inner: FileTrustStore,
    pub(crate) waiting: Arc<AtomicBool>,
}

impl dropsite_identity::TrustStore for ContendedLock {
    fn is_trusted(
        &self,
        id: &dropsite_identity::DeviceId,
    ) -> Result<bool, dropsite_identity::IdentityError> {
        self.inner.is_trusted(id)
    }
    fn get(
        &self,
        id: &dropsite_identity::DeviceId,
    ) -> Result<Option<dropsite_identity::TrustedDeviceRecord>, dropsite_identity::IdentityError>
    {
        self.inner.get(id)
    }
    fn trust_generation(
        &self,
        id: &dropsite_identity::DeviceId,
    ) -> Result<Option<dropsite_identity::TrustGeneration>, dropsite_identity::IdentityError> {
        self.inner.trust_generation(id)
    }
    fn commit_if_trusted(
        &self,
        id: &dropsite_identity::DeviceId,
        required: Option<dropsite_identity::TrustGeneration>,
        commit: &mut dyn FnMut(),
    ) -> Result<bool, dropsite_identity::IdentityError> {
        if !self.waiting.swap(true, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(600));
        }
        self.inner.commit_if_trusted(id, required, commit)
    }
    fn trust_device(
        &self,
        record: dropsite_identity::TrustedDeviceRecord,
    ) -> Result<(), dropsite_identity::IdentityError> {
        self.inner.trust_device(record)
    }
    fn revoke_device(
        &self,
        id: &dropsite_identity::DeviceId,
    ) -> Result<bool, dropsite_identity::IdentityError> {
        self.inner.revoke_device(id)
    }
    fn list_trusted(
        &self,
    ) -> Result<Vec<dropsite_identity::TrustedDeviceRecord>, dropsite_identity::IdentityError> {
        self.inner.list_trusted()
    }
}

/// A user cancel that arrives while the finalizer waits for the publication
/// lock is before the commit point and must prevent publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_while_waiting_for_the_publication_lock_prevents_publishing() {
    let interrupted = interrupt(false).await;
    let waiting = Arc::new(AtomicBool::new(false));
    let store = Arc::new(ContendedLock {
        inner: FileTrustStore::open(interrupted.bob.path().join("trust.cbor")).unwrap(),
        waiting: waiting.clone(),
    });
    let mut receiver_config = config(interrupted.bob.path());
    receiver_config.trust_observation_interval = Duration::from_secs(3600);
    let (sender, receiver) = interrupted.restart_with(store, receiver_config).await;
    let shared = receiver.shared_for_test();
    let retry = tokio::spawn({
        let sender_shared = sender.shared_for_test();
        let ticket = receiver.snapshot().connection_ticket;
        let id = interrupted.record.commitment.id;
        async move {
            let ticket = dropsite_transport::ConnectionTicket::decode_string(&ticket).unwrap();
            crate::resume_retry_send::send_retry(sender_shared, ticket, id).await
        }
    });
    let local_id = until("publication lock wait", || {
        if !waiting.load(Ordering::SeqCst) {
            return None;
        }
        let registry = shared.transfer_registry.try_lock().ok()?;
        registry
            .single_file_trust_targets()
            .first()
            .map(|(local_id, ..)| *local_id)
    })
    .await;
    let cancelled = receiver
        .send(9, crate::CoreCommand::CancelTransfer { local_id })
        .await;
    assert!(cancelled.accepted, "{cancelled:?}");
    let state = retry.await.unwrap();
    assert!(
        !matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    let terminal = until("receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        terminal.view.state,
        TransferState::Cancelled {
            reason: "UserCancelled".into()
        }
    );
    assert!(!interrupted.bob.path().join("receive/payload.bin").exists());
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}
