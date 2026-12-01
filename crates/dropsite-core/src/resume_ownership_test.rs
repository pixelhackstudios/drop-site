//! Retained-stage ownership across identities sharing a receive directory
//! (review finding P1-16, owner decision D5).

use std::sync::Arc;

use dropsite_identity::FileTrustStore;
use dropsite_transfers::RecoveryOutcome;

use crate::resume_integration_test::{Interrupted, config, interrupt};
use crate::{CoreHandle, TransferState};

fn staging(receive: &std::path::Path, interrupted: &Interrupted) -> std::path::PathBuf {
    receive
        .join(".dropsite-staging")
        .join(&interrupted.record.staging_key)
}

fn outcome(core: &CoreHandle, interrupted: &Interrupted) -> Option<RecoveryOutcome> {
    core.snapshot()
        .startup_recovery_outcomes
        .iter()
        .find(|item| item.staging_key == interrupted.record.staging_key)
        .map(|item| item.outcome.clone())
}

async fn stop(core: CoreHandle) {
    let runtime = Arc::downgrade(&core.shared_for_test());
    core.shutdown().await;
    drop(core);
    crate::resume_integration_test::until("core exit", || {
        runtime.upgrade().is_none().then_some(())
    })
    .await;
}

/// Bob and Carol each keep a retained stage in Bob's receive directory. Each
/// profile restarts, sweeps and retries without touching the other's stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identities_sharing_a_receive_directory_preserve_each_others_stages() {
    let bob = interrupt(false).await;
    let carol = interrupt(false).await;
    let shared_receive = bob.bob.path().join("receive");
    std::fs::rename(
        staging(&carol.bob.path().join("receive"), &carol),
        staging(&shared_receive, &carol),
    )
    .unwrap();
    let mut carol_config = config(carol.bob.path());
    carol_config.receive_dir = Some(shared_receive.clone());
    let carol_trust =
        || Arc::new(FileTrustStore::open(carol.bob.path().join("trust.cbor")).unwrap());

    // Carol starts first: she must retain her own stage and leave Bob's alone.
    let (carol_sender, carol_core) = carol
        .restart_with(carol_trust(), carol_config.clone())
        .await;
    assert_eq!(carol_core.retained_resume_count().await, 1);
    assert!(staging(&shared_receive, &bob).join("resume.cbor").exists());
    assert_eq!(
        outcome(&carol_core, &bob),
        Some(RecoveryOutcome::PreservedForeignResume)
    );
    let carol_reserved = carol_core.budget_snapshot().reserved_staging_bytes;
    crate::resume_lifecycle::sweep_once(&carol_core.shared_for_test()).await;
    assert_eq!(carol_core.retained_resume_count().await, 1);
    assert_eq!(
        carol_core.budget_snapshot().reserved_staging_bytes,
        carol_reserved,
        "a foreign stage must not be charged to this profile"
    );
    assert!(staging(&shared_receive, &bob).join("resume.cbor").exists());
    stop(carol_sender).await;
    stop(carol_core).await;

    // Bob restarts, retains and completes his stage; Carol's survives.
    let (bob_sender, bob_core) = bob.restart().await;
    assert_eq!(bob_core.retained_resume_count().await, 1);
    assert_eq!(
        outcome(&bob_core, &carol),
        Some(RecoveryOutcome::PreservedForeignResume)
    );
    crate::resume_lifecycle::sweep_once(&bob_core.shared_for_test()).await;
    let state = bob_sender
        .retry_file(
            &bob_core.snapshot().connection_ticket,
            bob.record.commitment.id,
        )
        .await
        .unwrap();
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    // Sender completion can precede the receiver releasing its reservation.
    crate::resume_integration_test::until("receiver retry terminal", || {
        bob_core
            .snapshot()
            .terminal_transfers
            .back()
            .filter(|record| matches!(record.view.state, TransferState::Completed { .. }))
            .map(|_| ())
    })
    .await;
    assert_eq!(bob_core.retained_resume_count().await, 0);
    assert_eq!(bob_core.budget_snapshot().reserved_staging_bytes, 0);
    assert!(
        staging(&shared_receive, &carol)
            .join("resume.cbor")
            .exists()
    );
    stop(bob_sender).await;
    stop(bob_core).await;

    // Carol recovers her stage from the shared directory.
    let (carol_sender, carol_core) = carol.restart_with(carol_trust(), carol_config).await;
    assert_eq!(carol_core.retained_resume_count().await, 1);
    let state = carol_sender
        .retry_file(
            &carol_core.snapshot().connection_ticket,
            carol.record.commitment.id,
        )
        .await
        .unwrap();
    assert!(
        matches!(state, TransferState::Completed { .. }),
        "{state:?}"
    );
    assert_eq!(carol_core.retained_resume_count().await, 0);
    assert!(!staging(&shared_receive, &carol).exists());
    let published = std::fs::read_dir(&shared_receive)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| std::fs::read(entry.path()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(published, vec![bob.payload.clone(), carol.payload.clone()]);
    stop(carol_sender).await;
    stop(carol_core).await;
}
