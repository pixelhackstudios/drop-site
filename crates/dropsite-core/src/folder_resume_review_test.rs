use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use dropsite_identity::DeviceId;

use crate::resume_integration_test::until;
use crate::{CoreCommand, CoreHandle, TransferState};
use dropsite_identity::{FileTrustStore, TrustStore};

pub(crate) async fn revoke_sender_at_admission(
    sender: &CoreHandle,
    peer: DeviceId,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    destination: &Path,
) {
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("sender admission reached");
    let revoke = tokio::time::timeout(
        Duration::from_secs(2),
        sender.send(4, CoreCommand::RevokeTrust { device_id: peer }),
    )
    .await;
    release.send(()).unwrap();
    assert!(revoke.expect("revocation blocked after admission").accepted);
    let terminal = until("sender revoked retry terminal", || {
        sender.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        terminal.view.state,
        TransferState::Cancelled {
            reason: "TrustRevoked".into()
        }
    );
    assert!(!destination.exists());
}

pub(crate) async fn revoke_receiver_at_admission(
    receiver: &CoreHandle,
    peer: DeviceId,
    profile: &Path,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    decision_first: bool,
    destination: &Path,
) {
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("receiver admission reached");
    let store = FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    let revoke = receiver.send(5, CoreCommand::RevokeTrust { device_id: peer });
    tokio::pin!(revoke);
    let observed = tokio::select! {
        result = &mut revoke => panic!("revocation completed before admission resumed: {result:?}"),
        result = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                if !store.is_trusted(&peer).unwrap() { break; }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => result.is_ok(),
    };
    release.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), &mut revoke).await;
    assert_eq!(
        observed, !decision_first,
        "revocation was not ordered with receiver admission"
    );
    assert!(result.expect("revocation did not finish").accepted);
    assert!(!destination.exists());
}

pub(crate) async fn external_revoke_stalled_sender(
    sender: &CoreHandle,
    peer: DeviceId,
    profile: &Path,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    destination: &Path,
) {
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("sender admission reached");
    let shared = sender.shared_for_test();
    let id = shared
        .transfer_registry
        .lock()
        .await
        .transfer_trust_targets()
        .into_iter()
        .find(|(_, target, generation)| *target == peer && generation.is_some())
        .expect("registered folder retry")
        .0;
    let external = FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    let grant = external.get(&peer).unwrap().unwrap();
    let old = external.trust_generation(&peer).unwrap();
    assert!(external.revoke_device(&peer).unwrap());
    external.trust_device(grant).unwrap();
    assert_ne!(external.trust_generation(&peer).unwrap(), old);
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let result = shared
                .transfer_registry
                .lock()
                .await
                .check_active_and_trusted(id, || true);
            if matches!(
                result,
                Err(crate::transfer_registry::RegisterError::Cancelled(
                    dropsite_protocol::TransferCancelReason::TrustRevoked
                ))
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    release.send(()).unwrap();
    observed.expect("external revocation not observed during stalled retry");
    let terminal = until("externally revoked sender retry", || {
        sender.snapshot().terminal_transfers.back().cloned()
    })
    .await;
    assert_eq!(
        terminal.view.state,
        TransferState::Cancelled {
            reason: "TrustRevoked".into()
        }
    );
    assert!(!destination.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn folder_retry_sender_releases_trust_gate_after_admission() {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some() {
        crate::folder_resume_initial_test::exercise(
            false,
            true,
            crate::folder_resume_initial_test::Retry::RevokeSenderAtAdmission,
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn folder_retry_receiver_orders_admission_before_revocation() {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some() {
        crate::folder_resume_initial_test::exercise(
            false,
            true,
            crate::folder_resume_initial_test::Retry::RevokeReceiverAfterDecision,
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn folder_retry_receiver_orders_revocation_before_admission() {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some() {
        crate::folder_resume_initial_test::exercise(
            false,
            true,
            crate::folder_resume_initial_test::Retry::RevokeReceiverBeforeDecision,
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn external_revocation_cancels_stalled_folder_retry() {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some() {
        crate::folder_resume_initial_test::exercise(
            false,
            true,
            crate::folder_resume_initial_test::Retry::ExternalRevokeSender,
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn external_revocation_cancels_streaming_folder_retry() {
    if std::env::var_os("DROPSITE_TEST_PERSISTENT_SOURCE").is_some() {
        crate::folder_resume_initial_test::exercise(
            false,
            true,
            crate::folder_resume_initial_test::Retry::ExternalRevokeStreaming,
        )
        .await;
    }
}
