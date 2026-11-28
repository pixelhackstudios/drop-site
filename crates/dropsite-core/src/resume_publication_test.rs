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
