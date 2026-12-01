use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use dropsite_identity::{FileTrustStore, LocalIdentity, TrustStore};

use crate::resume_integration_test::{config, trust, until};
use crate::resume_publication_test::ContendedLock;
use crate::{CoreCommand, TransferState, start_core_with_config};

#[derive(Clone, Copy)]
enum Change {
    Revoke,
    Repair,
    RepairWithBoundGeneration,
    CancelDuringLockWait,
    CollisionThenRevoke,
}

async fn exercise_publication(change: Change) {
    let alice = tempfile::tempdir().unwrap();
    let bob = tempfile::tempdir().unwrap();
    let folder = alice.path().join("project");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("contents"), b"verified folder content").unwrap();
    let sender_id = LocalIdentity::generate("sender").unwrap();
    let receiver_id = LocalIdentity::generate("receiver").unwrap();
    let peer = sender_id.device_id();
    let sender_trust = trust(alice.path(), &receiver_id);
    let receiver_trust = trust(bob.path(), &sender_id);
    let generation = receiver_trust.trust_generation(&peer).unwrap().unwrap();
    let waiting = Arc::new(AtomicBool::new(false));
    let receiver_trust: Arc<dyn TrustStore> = if matches!(change, Change::CancelDuringLockWait) {
        Arc::new(ContendedLock {
            inner: FileTrustStore::open(bob.path().join("trust.cbor")).unwrap(),
            waiting: waiting.clone(),
        })
    } else {
        receiver_trust
    };

    let calls = Arc::new(AtomicUsize::new(0));
    let destination = bob.path().join("receive/project");
    let mut receiver_config = config(bob.path());
    receiver_config.trust_observation_interval = Duration::from_secs(3600);
    receiver_config.before_publication = Some(Arc::new({
        let calls = calls.clone();
        let destination = destination.clone();
        let trust_path = bob.path().join("trust.cbor");
        move || {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            if matches!(change, Change::CancelDuringLockWait) {
                return;
            }
            if matches!(change, Change::CollisionThenRevoke) && attempt == 0 {
                fs::create_dir(&destination).unwrap();
                fs::write(destination.join("contents"), b"existing content").unwrap();
                return;
            }

            let external = FileTrustStore::open(&trust_path).unwrap();
            let grant = external.get(&peer).unwrap().unwrap();
            assert!(external.revoke_device(&peer).unwrap());
            if matches!(change, Change::Repair | Change::RepairWithBoundGeneration) {
                external.trust_device(grant).unwrap();
            }
        }
    }));
    let sender = start_core_with_config(sender_id, sender_trust, config(alice.path()))
        .await
        .unwrap();
    let receiver = start_core_with_config(receiver_id, receiver_trust, receiver_config)
        .await
        .unwrap();
    assert!(
        sender
            .send(
                1,
                CoreCommand::SendFolder {
                    ticket: receiver.snapshot().connection_ticket,
                    source_path: folder,
                },
            )
            .await
            .accepted
    );
    let local_id = until("folder offer", || {
        receiver
            .snapshot()
            .pending_transfer_offers
            .values()
            .next()
            .map(|offer| offer.local_id)
    })
    .await;
    if matches!(change, Change::RepairWithBoundGeneration) {
        receiver
            .shared_for_test()
            .transfer_registry
            .lock()
            .await
            .bind_resume_generation(local_id, generation);
    }
    assert!(
        receiver
            .send(
                2,
                CoreCommand::RespondToTransferOffer {
                    local_id,
                    accept: true,
                },
            )
            .await
            .accepted
    );
    if matches!(change, Change::CancelDuringLockWait) {
        until("folder publication lock wait", || {
            waiting.load(Ordering::SeqCst).then_some(())
        })
        .await;
        assert!(
            receiver
                .send(3, CoreCommand::CancelTransfer { local_id })
                .await
                .accepted
        );
    }

    let terminal = until("folder receiver terminal", || {
        receiver.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    match change {
        Change::Repair => {
            assert!(matches!(
                terminal.view.state,
                TransferState::Completed { .. }
            ));
            assert_eq!(
                fs::read(destination.join("contents")).unwrap(),
                b"verified folder content"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
        Change::Revoke | Change::RepairWithBoundGeneration | Change::CollisionThenRevoke => {
            assert_eq!(
                terminal.view.state,
                TransferState::Cancelled {
                    reason: "TrustRevoked".into()
                }
            );
            if matches!(change, Change::CollisionThenRevoke) {
                assert_eq!(calls.load(Ordering::SeqCst), 2);
                assert_eq!(
                    fs::read(destination.join("contents")).unwrap(),
                    b"existing content"
                );
                assert!(!bob.path().join("receive/project (1)").exists());
            } else {
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                assert!(!destination.exists());
            }
        }
        Change::CancelDuringLockWait => {
            assert_eq!(
                terminal.view.state,
                TransferState::Cancelled {
                    reason: "UserCancelled".into()
                }
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(!destination.exists());
        }
    }
    assert_eq!(receiver.budget_snapshot().reserved_staging_bytes, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_revocation_at_folder_publication_prevents_rename() {
    exercise_publication(Change::Revoke).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_membership_allows_ordinary_folder_publication_after_repairing() {
    exercise_publication(Change::Repair).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_collision_retry_checks_authorization_again() {
    exercise_publication(Change::CollisionThenRevoke).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_publication_checks_bound_generation_after_repairing() {
    exercise_publication(Change::RepairWithBoundGeneration).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_during_folder_publication_lock_wait_prevents_rename() {
    exercise_publication(Change::CancelDuringLockWait).await;
}
