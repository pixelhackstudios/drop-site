//! Receiver retention capacity across a retained stage's transition into an
//! active retry (review item: retained-to-active ownership).

use std::time::Duration;

use crate::TransferState;
use crate::resume_integration_test::{config, interrupt, until};

/// Bob retains one transfer from Alice (per-peer limit 2). While its retry is
/// activating, the claim is out of the dormant registry but still occupies a
/// slot: only one more resumable receive from Alice may be admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activating_retry_keeps_its_retention_slot() {
    let interrupted = interrupt(false).await;
    let mut receiver_config = config(interrupted.bob.path());
    receiver_config.retry_activation_delay = Duration::from_secs(4);
    let trust =
        dropsite_identity::FileTrustStore::open(interrupted.bob.path().join("trust.cbor")).unwrap();
    let (sender, receiver) = interrupted
        .restart_with(std::sync::Arc::new(trust), receiver_config)
        .await;
    let ticket = receiver.snapshot().connection_ticket;
    let id = interrupted.record.commitment.id;
    let retry = tokio::spawn({
        let shared = sender.shared_for_test();
        let ticket = ticket.clone();
        async move {
            let ticket = dropsite_transport::ConnectionTicket::decode_string(&ticket).unwrap();
            crate::resume_retry_send::send_retry(shared, ticket, id).await
        }
    });
    let shared = receiver.shared_for_test();
    until("retry activating", || {
        let registry = shared.transfer_registry.try_lock().ok()?;
        (!registry.single_file_trust_targets().is_empty()).then_some(())
    })
    .await;
    assert_eq!(
        receiver.retained_resume_count().await,
        0,
        "claim is activating"
    );

    // Two new resumable receives from Alice ask for admission, exactly as
    // `resume_initial_receive::negotiate` does. The sender's own per-peer
    // limit would stop real same-sender traffic first, so the receiver's
    // accounting is exercised directly.
    let peer = interrupted.record.commitment.sender;
    let first = crate::resume_capacity::try_reserve(&shared, peer).await;
    let second = crate::resume_capacity::try_reserve(&shared, peer).await;
    assert!(first.is_some());
    assert!(
        second.is_none(),
        "the activating retry must keep its slot (per-peer limit 2)"
    );
    drop((first, second));
    let state = retry.await.unwrap();
    assert!(
        matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}
