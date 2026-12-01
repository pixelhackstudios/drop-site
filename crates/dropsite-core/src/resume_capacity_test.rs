//! Receiver retention capacity across a retained stage's transition into an
//! active retry (review item: retained-to-active ownership).

use std::sync::Arc;
use std::time::Duration;

use dropsite_identity::DeviceId;
use dropsite_transfers::{ConfinedReceiveRoot, StagedTransfer, TransferError};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::engine::RuntimeShared;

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
    let root = shared.get_or_open_receive_root().await.unwrap().unwrap();
    let first = new_stage(&shared, &root);
    reserve_stage(&shared, &root, &first, peer).await.unwrap();
    let second = new_stage(&shared, &root);
    assert!(
        matches!(
            reserve_stage(&shared, &root, &second, peer).await,
            Err(TransferError::ResumeCapacityExhausted(_))
        ),
        "the activating retry must keep its slot (per-peer limit 2)"
    );
    first.cleanup(&root).unwrap();
    second.cleanup(&root).unwrap();
    let state = retry.await.unwrap();
    assert!(
        matches!(state, Ok(TransferState::Completed { .. })),
        "{state:?}"
    );
    sender.shutdown().await;
    receiver.shutdown().await;
}

const SHARED_CAPACITY_PROFILE: &str = "DROPSITE_TEST_SHARED_CAPACITY_PROFILE";
const DIFFERENT_RECEIVE_ROOT: &str = "DROPSITE_TEST_CAPACITY_DIFFERENT_RECEIVE_ROOT";
const SHARED_CAPACITY_TEST_PEER: [u8; 32] = [0x53; 32];

fn shared_capacity_keystore(
    profile: &std::path::Path,
) -> dropsite_identity::EncryptedFileSecretStore {
    dropsite_identity::EncryptedFileSecretStore::new(
        profile.join("identity.keystore"),
        dropsite_identity::SecretBytes::new(b"isolated capacity fixture".to_vec()),
    )
    .unwrap()
}

async fn start_shared_capacity_receiver(
    profile: &std::path::Path,
    distinct_root: bool,
) -> crate::CoreHandle {
    use dropsite_identity::SecretStore;

    let identity = shared_capacity_keystore(profile)
        .load_identity()
        .unwrap()
        .unwrap();
    let trust = dropsite_identity::FileTrustStore::open(profile.join("trust.cbor")).unwrap();
    let mut config = config(profile);
    if distinct_root {
        config.receive_dir = Some(profile.join("alternate-receive"));
    }
    crate::start_core_with_config(identity, Arc::new(trust), config)
        .await
        .unwrap()
}

#[tokio::test]
async fn shared_capacity_child() {
    let Some(profile) = std::env::var_os(SHARED_CAPACITY_PROFILE) else {
        return;
    };
    let profile = std::path::PathBuf::from(profile);
    let receiver = start_shared_capacity_receiver(
        &profile,
        std::env::var_os(DIFFERENT_RECEIVE_ROOT).is_some(),
    )
    .await;
    let shared = receiver.shared_for_test();
    let peer = dropsite_identity::DeviceId::from_ed25519_bytes(SHARED_CAPACITY_TEST_PEER);
    let root = shared.get_or_open_receive_root().await.unwrap().unwrap();
    let stage = new_stage(&shared, &root);
    let admitted = match reserve_stage(&shared, &root, &stage, peer).await {
        Ok(()) => true,
        Err(TransferError::ResumeCapacityExhausted(_)) => false,
        Err(error) => panic!("unexpected admission error: {error}"),
    };
    stage.cleanup(&root).unwrap();
    std::fs::write(
        profile.join("child-admitted"),
        if admitted { "yes" } else { "no" },
    )
    .unwrap();
    receiver.shutdown().await;
}

/// Exercise the admission call used by resume negotiation while a separate
/// receiver process holds the full per-peer allowance for the same profile.
#[tokio::test]
async fn receiver_capacity_is_shared_by_processes_in_the_same_profile() {
    use dropsite_identity::SecretStore;

    let profile = tempfile::tempdir().unwrap();
    shared_capacity_keystore(profile.path())
        .save_identity(&dropsite_identity::LocalIdentity::generate("shared-profile").unwrap())
        .unwrap();
    let receiver = start_shared_capacity_receiver(profile.path(), false).await;
    let shared = receiver.shared_for_test();
    let peer = dropsite_identity::DeviceId::from_ed25519_bytes(SHARED_CAPACITY_TEST_PEER);
    let root = shared.get_or_open_receive_root().await.unwrap().unwrap();
    let mut held = Vec::new();
    for _ in 0..dropsite_transfers::MAX_RESUME_RECORDS_PER_PEER {
        let stage = new_stage(&shared, &root);
        reserve_stage(&shared, &root, &stage, peer).await.unwrap();
        held.push(stage);
    }
    for distinct_root in [false, true] {
        assert_eq!(
            child_admitted(profile.path(), distinct_root).await,
            "no",
            "second process exceeded the per-peer limit"
        );
    }
    // Drop the liveness lock without cleaning the stage, as for a failed
    // cleanup. Admission on the second root still cannot use its slot.
    let incomplete = held.pop().unwrap();
    let key = incomplete.staging_key.clone();
    drop(incomplete);
    assert_eq!(child_admitted(profile.path(), true).await, "no");
    root.cleanup_transfer_staging(&key).unwrap();
    assert_eq!(child_admitted(profile.path(), true).await, "yes");
    for stage in held {
        stage.cleanup(&root).unwrap();
    }
    receiver.shutdown().await;
}

async fn child_admitted(profile: &std::path::Path, distinct_root: bool) -> String {
    let child = tokio::task::spawn_blocking({
        let profile = profile.to_path_buf();
        move || {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", "resume_capacity_test::shared_capacity_child"])
                .env(SHARED_CAPACITY_PROFILE, profile);
            if distinct_root {
                command.env(DIFFERENT_RECEIVE_ROOT, "1");
            }
            command.output().unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        child.status.success(),
        "child stdout: {}\nchild stderr: {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    std::fs::read_to_string(profile.join("child-admitted")).unwrap()
}

fn new_stage(shared: &RuntimeShared, root: &ConfinedReceiveRoot) -> StagedTransfer {
    let mut key = [0; 16];
    OsRng.fill_bytes(&mut key);
    root.create_staged_transfer(
        &hex::encode(key),
        shared.budgets.try_acquire_open_file().unwrap(),
        shared.budgets.try_acquire_open_file().unwrap(),
    )
    .unwrap()
}

async fn reserve_stage(
    shared: &RuntimeShared,
    root: &Arc<ConfinedReceiveRoot>,
    stage: &StagedTransfer,
    peer: DeviceId,
) -> Result<(), TransferError> {
    crate::resume_capacity::reserve(shared, root.clone(), stage.staging_key.clone(), peer).await
}
